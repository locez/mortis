//! Portage package sets (`@system`, `@profile`, `@selected`, `@world`,
//! `@preserved-rebuild`, `/etc/portage/sets/`, `sets.conf`, and lightweight
//! zero-VDB set discovery for completions).

use std::collections::{BTreeMap, BTreeSet};
use std::io::ErrorKind;
use std::path::Path;

use crate::StoreError;

use super::parse::{
    MAX_CONFIG_FILE_BYTES, grab_file, merge_ini, parse_preserved_libs_json, read_lossy,
    read_regular_file_capped, walk_config_files,
};
use super::repos::interp_ini_value;
use super::{
    ConfiguredSet, PackageSets, ProfileNode, RepoConfig, join_under, resolve_global_config,
};

const HOST_SETS_DIR: &str = "/usr/share/portage/config/sets";
const DEFAULT_SET_CLASS: &str = "portage.sets.files.StaticFileSet";
const MAX_SET_EXPAND_DEPTH: usize = 64;

#[allow(clippy::too_many_arguments)]
pub(super) fn load_sets(
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    eroot: &Path,
    etc_portage: &Path,
    repos: &[RepoConfig],
    profiles: &[ProfileNode],
    warnings: &mut Vec<String>,
) -> Result<PackageSets, StoreError> {
    let mut system = Vec::new();
    let mut profile = Vec::new();
    for node in profiles {
        // Per Portage `_sets/ProfilePackageSet.py:40` & `LocationsManager.py:182`:
        // `@profile` is gated strictly on `"profile-set"` in `profile_formats`
        // (`/etc/portage/profile` always carries `"profile-set"`).
        let allow_profile_set = node.profile_formats.iter().any(|f| f == "profile-set")
            || node
                .repo
                .as_deref()
                .and_then(|name| repos.iter().find(|r| r.name == name))
                .is_some_and(|r| r.profile_formats.iter().any(|f| f == "profile-set"));
        for line in &node.packages {
            if let Some(atom) = line.strip_prefix("-*") {
                system.retain(|x| x != atom);
            } else if let Some(atom) = line.strip_prefix('*') {
                if !system.iter().any(|x| x == atom) {
                    system.push(atom.to_owned());
                }
            } else if allow_profile_set {
                if let Some(atom) = line.strip_prefix('-') {
                    profile.retain(|x| x != atom);
                } else if !profile.iter().any(|x| x == line) {
                    profile.push(line.clone());
                }
            }
        }
    }

    let sets_dir = etc_portage.join("sets");
    let mut custom = BTreeMap::new();
    for file in walk_config_files(&sets_dir)? {
        let Ok(rel) = file.strip_prefix(&sets_dir) else {
            continue;
        };
        let name = rel.to_string_lossy().into_owned();
        if name.is_empty() || name.ends_with(".metadata") {
            continue;
        }
        custom.insert(name, grab_file(&file, false)?);
    }
    let mut sets_conf = BTreeMap::new();
    for file in walk_config_files(&etc_portage.join("sets.conf"))? {
        merge_ini(&read_lossy(&file)?, &mut sets_conf);
    }
    let configured_sets =
        load_configured_sets(config_root, repos, &sets_conf, Path::new(HOST_SETS_DIR))?;

    let var_portage = join_under(eroot, "var/lib/portage");
    let selected_packages = grab_optional_list(&var_portage.join("world"), warnings);
    let world_sets: Vec<String> = grab_optional_list(&var_portage.join("world_sets"), warnings)
        .into_iter()
        .map(|s| s.trim_start_matches('@').to_owned())
        .collect();
    let mut world_sets_atoms = Vec::new();
    let mut seen_sets = BTreeSet::new();
    for set_name in &world_sets {
        expand_world_set_atoms(
            set_name,
            &custom,
            &configured_sets,
            config_root,
            root,
            eprefix,
            eroot,
            repos,
            &mut seen_sets,
            &mut world_sets_atoms,
            0,
        );
    }
    let mut selected = selected_packages.clone();
    for atom in &world_sets_atoms {
        if !selected.contains(atom) {
            selected.push(atom.clone());
        }
    }

    let preserved_path = var_portage.join("preserved_libs_registry");
    let mut preserved_rebuild_error = None;
    let preserved_rebuild = match read_regular_file_capped(
        &preserved_path,
        MAX_CONFIG_FILE_BYTES,
        "preserved_libs_registry",
        |_| true,
    ) {
        Ok(Some(bytes)) => {
            let text = String::from_utf8(bytes).map_err(|_| StoreError::Parse {
                what: "preserved_libs_registry".to_owned(),
                line: None,
                reason: "invalid UTF-8".to_owned(),
            })?;
            parse_preserved_libs_json(&text)?
        }
        Ok(None) => Vec::new(),
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::NotFound => Vec::new(),
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
            preserved_rebuild_error = Some(format!(
                "cannot read {}: {source} (run as root or join the 'portage' group to query @preserved-rebuild)",
                preserved_path.display()
            ));
            Vec::new()
        }
        Err(e) => return Err(e),
    };

    Ok(PackageSets {
        system,
        profile,
        selected,
        selected_packages,
        world_sets,
        world_sets_atoms,
        preserved_rebuild,
        preserved_rebuild_error,
        custom,
        sets_conf,
        configured_sets,
    })
}

#[allow(clippy::too_many_arguments)]
fn expand_world_set_atoms(
    set_name: &str,
    custom: &BTreeMap<String, Vec<String>>,
    configured_sets: &BTreeMap<String, ConfiguredSet>,
    config_root: &Path,
    root: &Path,
    eprefix: &str,
    eroot: &Path,
    repos: &[RepoConfig],
    seen_sets: &mut BTreeSet<String>,
    out: &mut Vec<String>,
    depth: usize,
) {
    if depth >= MAX_SET_EXPAND_DEPTH || !seen_sets.insert(set_name.to_owned()) {
        return;
    }
    let entries: Option<Vec<String>> = custom.get(set_name).cloned().or_else(|| {
        let cfg = configured_sets.get(set_name)?;
        if cfg.class != DEFAULT_SET_CLASS && !cfg.class.ends_with(".StaticFileSet") {
            return None;
        }
        let raw_filename = cfg.fields.get("filename")?.trim();
        if raw_filename.is_empty() {
            return None;
        }
        let mut resolved = interp_ini_value(
            raw_filename,
            &cfg.fields,
            &BTreeMap::new(),
            root,
            eroot,
            eprefix,
            config_root,
        );
        resolved = substitute_repo_vars(&resolved, repos);
        grab_file(Path::new(&resolved), false).ok()
    });
    if let Some(entries) = entries {
        for raw in entries {
            if let Some(nested) = raw.strip_prefix('@') {
                expand_world_set_atoms(
                    nested,
                    custom,
                    configured_sets,
                    config_root,
                    root,
                    eprefix,
                    eroot,
                    repos,
                    seen_sets,
                    out,
                    depth + 1,
                );
            } else if !out.contains(&raw) {
                out.push(raw);
            }
        }
    }
}

/// Replaces `${repository:<name>}` placeholders per Portage `StaticFileSet`
/// in a single left-to-right pass (never re-scanning replaced paths).
fn substitute_repo_vars(raw: &str, repos: &[RepoConfig]) -> String {
    const PREFIX: &str = "${repository:";
    if !raw.contains(PREFIX) {
        return raw.to_owned();
    }
    let mut out = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find(PREFIX) {
        out.push_str(&rest[..start]);
        let after_prefix = &rest[start + PREFIX.len()..];
        let Some(end_rel) = after_prefix.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let repo_name = &after_prefix[..end_rel];
        if let Some(repo) = repos
            .iter()
            .find(|r| r.name == repo_name || r.aliases.iter().any(|a| a == repo_name))
        {
            out.push_str(&repo.location.to_string_lossy());
        } else {
            out.push_str(&rest[start..start + PREFIX.len() + end_rel + 1]);
        }
        rest = &after_prefix[end_rel + 1..];
    }
    out.push_str(rest);
    out
}

/// Loads configured sets following Portage `load_default_config` order:
/// global `sets/*.conf` -> `<repo>/sets.conf` -> `/etc/portage/sets.conf`.
pub(super) fn load_configured_sets(
    config_root: &Path,
    repos: &[RepoConfig],
    user_sets_conf: &BTreeMap<String, BTreeMap<String, String>>,
    host_fallback: &Path,
) -> Result<BTreeMap<String, ConfiguredSet>, StoreError> {
    let mut merged = BTreeMap::new();
    if let Some(global_dir) =
        resolve_global_config(config_root, "usr/share/portage/config/sets", host_fallback)
    {
        for file in walk_config_files(&global_dir)? {
            merge_ini(&read_lossy(&file)?, &mut merged);
        }
    }
    for repo in repos {
        for file in walk_config_files(&repo.location.join("sets.conf"))? {
            merge_ini(&read_lossy(&file)?, &mut merged);
        }
    }
    for (section, fields) in user_sets_conf {
        merged
            .entry(section.clone())
            .or_default()
            .extend(fields.iter().map(|(k, v)| (k.clone(), v.clone())));
    }
    Ok(finalize_configured_sets(merged))
}

fn finalize_configured_sets(
    merged: BTreeMap<String, BTreeMap<String, String>>,
) -> BTreeMap<String, ConfiguredSet> {
    let mut out = BTreeMap::new();
    for (section, mut fields) in merged {
        if section == "DEFAULT" {
            continue;
        }
        if fields.get("multiset").is_some_and(|v| is_ini_true(v)) {
            continue;
        }
        let set_name = fields
            .get("name")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .unwrap_or(section.as_str())
            .to_owned();
        let class = fields
            .remove("class")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_SET_CLASS.to_owned());
        out.insert(set_name, ConfiguredSet { class, fields });
    }
    out
}

fn is_ini_true(val: &str) -> bool {
    matches!(
        val.trim().to_ascii_lowercase().as_str(),
        "1" | "yes" | "on" | "true"
    )
}

/// Lightweight, zero-VDB discovery of available Portage package set names
/// (without leading `@`) mapped to a short human-readable description or
/// Portage class hint.
///
/// Designed for shell completions (`< 2 ms`): reads only global `sets/*.conf`,
/// `<config_root>/etc/portage/sets.conf`, and `<config_root>/etc/portage/sets/`
/// without loading profiles, repositories, or `/var/db/pkg`. Skips
/// `multiset = true` sections (such as `[usersets]`).
pub fn discover_set_names(config_root: &Path) -> BTreeMap<String, String> {
    discover_set_names_with_fallback(config_root, Path::new(HOST_SETS_DIR))
}

pub(super) fn discover_set_names_with_fallback(
    config_root: &Path,
    host_fallback: &Path,
) -> BTreeMap<String, String> {
    const CORE_BUILTINS: [&str; 8] = [
        "installed",
        "preserved-rebuild",
        "profile",
        "selected",
        "selected-packages",
        "selected-sets",
        "system",
        "world",
    ];

    let mut out: BTreeMap<String, String> = CORE_BUILTINS
        .into_iter()
        .map(|k| {
            (
                k.to_owned(),
                known_set_description(k).unwrap_or("").to_owned(),
            )
        })
        .collect();

    let etc_portage = join_under(config_root, "etc/portage");
    let mut merged = BTreeMap::new();
    if let Some(global_dir) =
        resolve_global_config(config_root, "usr/share/portage/config/sets", host_fallback)
        && let Ok(files) = walk_config_files(&global_dir)
    {
        for file in files {
            if let Ok(text) = read_lossy(&file) {
                merge_ini(&text, &mut merged);
            }
        }
    }
    if let Ok(files) = walk_config_files(&etc_portage.join("sets.conf")) {
        for file in files {
            if let Ok(text) = read_lossy(&file) {
                merge_ini(&text, &mut merged);
            }
        }
    }

    for (name, cfg) in finalize_configured_sets(merged) {
        let desc = known_set_description(&name)
            .map(str::to_owned)
            .unwrap_or_else(|| {
                if cfg.class == DEFAULT_SET_CLASS {
                    "Custom Portage set".to_owned()
                } else {
                    cfg.class
                }
            });
        out.insert(name, desc);
    }

    let sets_dir = etc_portage.join("sets");
    if let Ok(files) = walk_config_files(&sets_dir) {
        for file in files {
            if let Ok(rel) = file.strip_prefix(&sets_dir)
                && let Some(name) = rel.to_str()
                && !name.is_empty()
                && !name.ends_with(".metadata")
            {
                out.entry(name.to_owned())
                    .or_insert_with(|| "Custom Portage set".to_owned());
            }
        }
    }

    out
}

fn known_set_description(name: &str) -> Option<&'static str> {
    Some(match name {
        "world" => "Selected packages + system + profile",
        "system" => "Base system packages",
        "profile" => "Profile system/default packages",
        "selected" => "User-selected packages (/var/lib/portage/world)",
        "selected-packages" => "User-selected package atoms",
        "selected-sets" => "User-selected package sets",
        "installed" => "All installed packages",
        "preserved-rebuild" => "Packages linking preserved libraries",
        "live-rebuild" => "Installed live ebuilds (PROPERTIES=live)",
        "deprecated-live-rebuild" => "Installed ebuilds inheriting live eclasses",
        "module-rebuild" => "Packages owning kernel modules (/lib/modules)",
        "x11-module-rebuild" => "X11 driver/module packages",
        "golang-rebuild" => "Installed packages built with Go",
        "rust-rebuild" => "Installed packages built with Rust",
        "rebuilt-binaries" => "Installed packages with newer matching binpkgs",
        "changed-subslot" => "Installed packages with changed subslots",
        "changed-deps" => "Installed packages with changed dependencies",
        "downgrade" => "Installed packages newer than visible ebuilds",
        "unavailable" => "Installed packages with no visible ebuild",
        "security" => "Packages affected by unapplied GLSAs",
        "smart-live-rebuild" => "Live ebuilds with upstream VCS changes",
        _ => return None,
    })
}

fn grab_optional_list(path: &Path, warnings: &mut Vec<String>) -> Vec<String> {
    match grab_file(path, false) {
        Ok(lines) => lines,
        Err(StoreError::Io { source, .. }) if source.kind() == ErrorKind::PermissionDenied => {
            warnings.push(format!("cannot read {}: {source}", path.display()));
            Vec::new()
        }
        Err(e) => {
            warnings.push(format!("ignoring {}: {e}", path.display()));
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::io::ErrorKind;
    use std::os::unix::fs::PermissionsExt;

    use super::super::tests::TempRoot;
    use super::super::{LoadOptions, PortageConfig};

    #[test]
    fn preserved_libs_registry_permission_denied_is_deferred() {
        let tmp = TempRoot::new("preserved-perm");
        tmp.write("usr/share/portage/config/repos.conf", "");
        tmp.write(
            "var/lib/portage/preserved_libs_registry",
            r#"{"dev-libs/foo:0": ["dev-libs/foo-1.0", "42", ["/usr/lib64/libfoo.so.1"]]}"#,
        );
        let registry = tmp.0.join("var/lib/portage/preserved_libs_registry");
        fs::set_permissions(&registry, fs::Permissions::from_mode(0o000)).unwrap();

        // Skip when the current process bypasses mode 000 (e.g., running as root).
        let is_denied = matches!(
            fs::read_to_string(&registry),
            Err(ref e) if e.kind() == ErrorKind::PermissionDenied
        );
        if !is_denied {
            let _ = fs::set_permissions(&registry, fs::Permissions::from_mode(0o644));
            return;
        }

        let loaded = PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            ..Default::default()
        });
        let _ = fs::set_permissions(&registry, fs::Permissions::from_mode(0o644));

        let cfg = loaded.unwrap();
        assert!(
            cfg.warnings.is_empty(),
            "unexpected eager warnings: {:?}",
            cfg.warnings
        );
        assert!(cfg.sets.preserved_rebuild.is_empty());
        let err = cfg
            .sets
            .preserved_rebuild_error
            .as_deref()
            .expect("preserved_rebuild_error should be recorded");
        assert!(err.contains(&registry.display().to_string()), "{err}");
        assert!(err.contains("'portage' group"), "{err}");
        assert!(err.contains("@preserved-rebuild"), "{err}");
    }

    #[test]
    fn preserved_libs_registry_missing_leaves_error_none() {
        let tmp = TempRoot::new("preserved-missing");
        tmp.write("usr/share/portage/config/repos.conf", "");
        let cfg = PortageConfig::load(&LoadOptions {
            config_root: tmp.0.clone(),
            root: tmp.0.clone(),
            ..Default::default()
        })
        .unwrap();
        assert!(cfg.warnings.is_empty());
        assert!(cfg.sets.preserved_rebuild.is_empty());
        assert!(cfg.sets.preserved_rebuild_error.is_none());
    }
}
