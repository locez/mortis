//! Pure/utility helpers split from `sets.rs` to keep module sizes lean.

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use mortis_pms::DepAtom;
use mortis_store::config::{ConfiguredSet, PortageConfig};
use mortis_store::snapshot::ElfLinkageSnapshot;
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::model::GroundedAtom;
use crate::policy::routing::parse_eapi_num;
use crate::sets_var::vdb_slot_atom;
use crate::target::TargetError;
use crate::universe::compute_built_use_sets;
use crate::updates::ScopedUpdates;

use super::ExpandedSet;
use super::multiset::read_grab_lines;

pub(super) fn plugin_expand_error(name: &str, class: &str, detail: String) -> TargetError {
    let mut hints = Vec::new();
    if detail.contains("ModuleNotFoundError") || detail.contains("ImportError") {
        hints.push(format!(
            "Ensure the Portage set plugin providing '{class}' for '@{name}' is installed"
        ));
    }
    TargetError {
        summary: format!("failed to expand package set '@{name}'"),
        explanation: detail,
        hints,
    }
}

pub(super) fn set_error(summary: String) -> TargetError {
    TargetError {
        summary,
        explanation: String::new(),
        hints: Vec::new(),
    }
}

/// Parses a boolean option from a `sets.conf` section matching Portage
/// `portage._sets.get_boolean`.
pub(super) fn parse_set_bool(
    cfg: &ConfiguredSet,
    set_name: &str,
    option: &str,
    default: bool,
) -> Result<bool, TargetError> {
    let Some(raw) = cfg.fields.get(option) else {
        return Ok(default);
    };
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "yes" | "on" | "true" => Ok(true),
        "0" | "no" | "off" | "false" => Ok(false),
        _ => Err(set_error(format!(
            "invalid value '{}' for option '{option}' in package set '@{set_name}'",
            raw.trim()
        ))),
    }
}

/// Replaces `${repository:<name>}` placeholders in a `StaticFileSet` path
/// matching Portage `StaticFileSet.singleBuilder`, preferring canonical
/// repository names over aliases in a single non-re-scanning left-to-right pass.
pub(super) fn substitute_repo_vars(
    raw: &str,
    config: &PortageConfig,
    set_name: &str,
) -> Result<(String, bool), TargetError> {
    const PREFIX: &str = "${repository:";
    if !raw.contains(PREFIX) {
        return Ok((raw.to_owned(), false));
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    let mut replaced = false;
    while let Some(start) = rest.find(PREFIX) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + PREFIX.len()..];
        let Some(end_rel) = after_prefix.find('}') else {
            out.push_str(&rest[start..]);
            return Ok((out, replaced));
        };
        let repo_name = &after_prefix[..end_rel];
        if repo_name.is_empty() {
            out.push_str(&rest[start..start + PREFIX.len() + 1]);
            rest = &after_prefix[1..];
            continue;
        }
        let loc = config
            .repos
            .iter()
            .find(|r| r.name == repo_name && !r.location.as_os_str().is_empty())
            .or_else(|| {
                config.repos.iter().find(|r| {
                    !r.location.as_os_str().is_empty()
                        && r.aliases.iter().any(|a| a == repo_name)
                })
            })
            .map(|r| r.location.as_path())
            .ok_or_else(|| {
                set_error(format!(
                    "could not find repository '{repo_name}' referenced by package set '@{set_name}'"
                ))
            })?;
        out.push_str(&loc.to_string_lossy());
        replaced = true;
        rest = &after_prefix[end_rel + 1..];
    }
    out.push_str(rest);
    Ok((out, replaced))
}

/// Anchors a `StaticFileSet` `filename` under `config.config_root` whenever
/// `config_root` is non-empty and not `/`, without double-prefixing paths
/// already interpolated under `config_root`.
pub(super) fn resolve_static_file_path(config: &PortageConfig, raw: &Path) -> PathBuf {
    let cfg_root = &config.config_root;
    if !cfg_root.as_os_str().is_empty() && cfg_root != Path::new("/") {
        if raw.starts_with(cfg_root) {
            return raw.to_path_buf();
        }
        if let Ok(rel) = raw.strip_prefix("/") {
            return cfg_root.join(rel);
        }
        return cfg_root.join(raw);
    }
    raw.to_path_buf()
}

/// Built-in default definitions mirroring `/usr/share/portage/config/sets/portage.conf`
/// so native sets still work cleanly in minimal fixtures without `portage.conf`.
pub(super) fn builtin_default_configured_set(name: &str) -> Option<ConfiguredSet> {
    let make = |class: &str, pairs: &[(&str, &str)]| ConfiguredSet {
        class: class.to_owned(),
        fields: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    };
    Some(match name {
        "module-rebuild" => make(
            "portage.sets.dbapi.OwnerSet",
            &[
                ("files", "/lib/modules"),
                ("exclude-files", "/usr/src/linux*"),
            ],
        ),
        "x11-module-rebuild" => make(
            "portage.sets.dbapi.OwnerSet",
            &[
                ("files", "/usr/lib*/xorg/modules"),
                ("exclude-files", "/usr/bin/Xorg"),
            ],
        ),
        "live-rebuild" => make(
            "portage.sets.dbapi.VariableSet",
            &[("variable", "PROPERTIES"), ("includes", "live")],
        ),
        "golang-rebuild" => make(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "BDEPEND"),
                ("includes", "dev-lang/go"),
                ("excludes_output", "dev-lang/go dev-lang/go-bootstrap"),
            ],
        ),
        "rust-rebuild" => make(
            "portage.sets.dbapi.VariableSet",
            &[
                ("variable", "BDEPEND"),
                ("includes", "dev-lang/rust dev-lang/rust-bin"),
                ("excludes_output", "dev-lang/rust dev-lang/rust-bin"),
            ],
        ),
        _ => return None,
    })
}

pub(super) fn push_preserved_consumer_indices(
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    elf: &ElfLinkageSnapshot,
    out: &mut ExpandedSet,
) {
    for idx in crate::depclean_libs::preserved_rebuild_consumers(Some(elf)) {
        if let Some(pkg) = vdb.packages.get(idx) {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
            out.preserved_slots
                .insert((eff_cpv.cpn(), eff_slot.slot.clone()));
            if let Ok(atom) = format!("{}:{}", eff_cpv.cpn(), eff_slot.slot).parse::<DepAtom>() {
                out.push_atom(atom);
            }
        }
    }
}

pub(super) fn merge_preserved_rebuild_sub_out(
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    sub_out: ExpandedSet,
    out: &mut ExpandedSet,
) {
    for w in sub_out.warnings {
        out.push_warning(w);
    }
    out.preserved_slots.extend(sub_out.preserved_slots);
    for atom in sub_out.atoms {
        if let Some(slot) = atom.slot.as_ref().and_then(|s| s.slot()) {
            out.preserved_slots
                .insert((atom.cpn.clone(), slot.to_owned()));
        } else {
            for cpn in updates.reverse_move_aliases(&atom.cpn) {
                for pkg in vdb.get(&cpn) {
                    let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
                    if atom.matches_pkg(
                        &eff_cpv,
                        Some(&eff_slot),
                        (!pkg.repo.is_empty()).then_some(pkg.repo.as_str()),
                    ) {
                        out.preserved_slots.insert((eff_cpv.cpn(), eff_slot.slot));
                    }
                }
            }
        }
        out.push_atom(atom);
    }
}

/// Expands all currently installed slots matching `atom` for `StaticFileSet`
/// `greedy = true`, emitting `<cp>:<slot>` per matching VDB package via
/// `vdb.by_cpn` + move aliases and canonical `PROJ-03` built USE flags.
pub(super) fn push_greedy_vdb_slots(
    config: &PortageConfig,
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    atom: &DepAtom,
    evaluator: &mut Option<UseEvaluator>,
    out: &mut ExpandedSet,
) {
    let empty_use = BTreeSet::new();
    let grounded =
        (!atom.use_deps.is_empty()).then(|| GroundedAtom::from_dep_atom(atom, &empty_use));
    if grounded.is_some() && evaluator.is_none() {
        *evaluator = Some(UseEvaluator::new(config));
    }
    for cpn in updates.reverse_move_aliases(&atom.cpn) {
        for pkg in vdb.get(&cpn) {
            let (eff_cpv, eff_slot) = updates.effective_vdb_cpv_slot(pkg);
            let pkg_repo = (!pkg.repo.is_empty()).then_some(pkg.repo.as_str());
            if !atom.matches_pkg(&eff_cpv, Some(&eff_slot), pkg_repo) {
                continue;
            }
            if let Some(g) = &grounded
                && !vdb_matches_use_deps(evaluator.as_ref().unwrap(), pkg, g)
            {
                continue;
            }
            if let Some(slot_atom) = vdb_slot_atom(updates, pkg) {
                out.push_atom(slot_atom);
            }
        }
    }
}

fn vdb_matches_use_deps(evaluator: &UseEvaluator, pkg: &VdbPkg, atom: &GroundedAtom) -> bool {
    let built = compute_built_use_sets(
        evaluator,
        parse_eapi_num(&pkg.eapi),
        &pkg.iuse,
        &pkg.use_enabled,
    );
    atom.matches_use(&built.iuse_effective, &built.enabled)
}

pub(super) fn push_raw_atoms<'a>(
    updates: &ScopedUpdates,
    vdb: &VdbIndex,
    source_label: &str,
    raws: impl IntoIterator<Item = &'a str>,
    strict: bool,
    out: &mut ExpandedSet,
) -> Result<(), TargetError> {
    for raw in raws {
        let t = raw.trim();
        if t.is_empty() {
            continue;
        }
        if let Ok(atom) = t.parse::<DepAtom>() {
            out.push_atom(updates.rewrite_root_atom(vdb, &atom));
        } else if strict {
            return Err(set_error(format!(
                "invalid or unrecognized entry '{t}' in {source_label}"
            )));
        } else {
            out.push_warning(format!("ignoring invalid entry '{t}' in {source_label}"));
        }
    }
    Ok(())
}

/// Returns atoms strictly belonging to `/var/lib/portage/world` (`@selected-packages`),
/// excluding `@world_sets` atoms that `PortageConfig` also unions into `sets.selected`
/// while preserving synthetic in-memory fixtures that populate only `sets.selected`.
pub(crate) fn selected_only_atoms(config: &PortageConfig) -> Vec<String> {
    let sets = &config.sets;
    if !sets.selected_packages.is_empty() {
        return sets.selected_packages.clone();
    }
    if !sets.world_sets_atoms.is_empty() {
        let ws: HashSet<&str> = sets.world_sets_atoms.iter().map(String::as_str).collect();
        return sets
            .selected
            .iter()
            .filter(|a| !ws.contains(a.as_str()))
            .cloned()
            .collect();
    }
    sets.selected.clone()
}

/// Returns `/var/lib/portage/world` atoms strictly (excluding `world_sets`),
/// using `config.sets.selected_packages` / `config.eroot()` and falling back to
/// `selected_only_atoms` for in-memory synthetic fixtures and pure Phase-1 snapshots.
pub(super) fn selected_package_atoms(config: &PortageConfig, pure_snapshot: bool) -> Vec<String> {
    if !config.sets.selected_packages.is_empty() {
        return config.sets.selected_packages.clone();
    }
    if !pure_snapshot {
        let eroot = config.eroot();
        if !eroot.as_os_str().is_empty() {
            let var_portage = eroot.join("var/lib/portage");
            let world_path = var_portage.join("world");
            if world_path.is_file() {
                return read_grab_lines(&world_path);
            }
            if var_portage.join("world_sets").is_file() {
                return Vec::new();
            }
        }
    }
    selected_only_atoms(config)
}
