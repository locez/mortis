//! Fail-closed sanitization for [`ResolveSnapshot`] before serialization.
//!
//! Enforces three mandatory privacy and security invariants:
//! 1. Redacts URL credentials (`userinfo@`) and sensitive query/fragment
//!    parameters across all mirrors, binrepos, sync URIs, extra opts, and
//!    surviving URL-bearing strings.
//! 2. Strips GnuPG keybox/keyring paths, `.netrc` references, raw
//!    `/etc/portage/env/*` contents, proxy variables, and any non-allowlisted
//!    or secret-like environment/configuration variables.
//! 3. Normalizes host-local paths to logical placeholders (preserving
//!    cross-root `ROOT != /` fidelity) unless [`SnapshotSanitizeOptions::raw_paths`]
//!    is explicitly enabled.

#[path = "sanitize_indexes.rs"]
mod indexes;
#[path = "sanitize_paths.rs"]
mod paths;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::config::{
    BinrepoConfig, ConfiguredSet, PackageSets, PortageConfig, PreservedLib, ProfileNode,
    RepoConfig, RepoProfileRules, RepoUpdates, StaticSetMeta, is_subsequence,
};

use self::indexes::{sanitize_binpkgs, sanitize_elf, sanitize_repos, sanitize_vdb};
use self::paths::{
    PathScrubber, is_non_empty_eprefix, sanitize_path_segment, sanitize_uri_or_local, unique_slug,
};
use super::ResolveSnapshot;

/// Controls optional aspects of [`sanitize_snapshot`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SnapshotSanitizeOptions {
    /// When `false` (default), host-local paths (`config_root`, `root`,
    /// `broot`, repo locations, `distdir`, `pkgdir`, etc.) are normalized to
    /// logical placeholders and scrubbed from warning strings.
    ///
    /// URL credentials, secret tokens, GnuPG paths, `.netrc` references, and
    /// raw `/etc/portage/env/*` files are ALWAYS stripped regardless of this flag.
    pub raw_paths: bool,
}

/// Returns a fail-closed sanitized clone of `snap` safe for serialization into
/// bug-report and offline-replay snapshot bundles.
pub fn sanitize_snapshot(
    snap: &ResolveSnapshot,
    opts: &SnapshotSanitizeOptions,
) -> ResolveSnapshot {
    let mut out = snap.clone();

    let dynamic_expand = collect_dynamic_use_expand_vars(&out);
    let scrubber = PathScrubber::from_snapshot(&out, opts.raw_paths);

    let ResolveSnapshot {
        // Wire schema version integer; passthrough.
        schema_version: _,
        config,
        repos,
        vdb,
        broot_vdb,
        binpkgs,
        // SHA-256 hex digests keyed by `(Cpv, main_slot)`; passthrough.
        user_patch_digests: _,
        expanded_sets,
        elf_linkage,
        // Gentoo category names (`dev-libs`, etc.); passthrough.
        configured_categories: _,
    } = &mut out;

    sanitize_config(config, &dynamic_expand, &scrubber, opts.raw_paths);
    sanitize_repos(repos, &scrubber, opts.raw_paths);
    sanitize_vdb(vdb, &scrubber, opts.raw_paths);
    if let Some(broot_vdb) = broot_vdb.as_mut() {
        sanitize_vdb(broot_vdb, &scrubber, opts.raw_paths);
    }
    sanitize_binpkgs(binpkgs, &dynamic_expand, &scrubber, opts.raw_paths);
    for atoms in expanded_sets.values_mut() {
        for atom in atoms {
            *atom = scrubber.scrub_text(atom);
        }
    }
    if let Some(elf) = elf_linkage.as_mut() {
        sanitize_elf(elf, &scrubber);
    }

    out
}

fn sanitize_config(
    cfg: &mut PortageConfig,
    dynamic_expand: &BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let PortageConfig {
        config_root,
        root,
        broot,
        eprefix,
        // Logical repository identifier; passthrough.
        main_repo: _,
        repos,
        binrepos,
        make_globals,
        make_conf,
        env_overrides,
        vars,
        profiles,
        repo_rules,
        // PMS atom/token rules (no URLs or host paths; env file contents filtered via `env_files`).
        user_package_use: _,
        user_package_mask: _,
        user_package_unmask: _,
        user_package_keywords: _,
        user_package_license: _,
        user_package_properties: _,
        user_package_accept_restrict: _,
        user_package_env: _,
        env_files,
        env_file_chains,
        // Portage variable names, CPVs, and license group names; passthrough.
        profile_only_vars: _,
        package_provided: _,
        license_groups: _,
        thirdparty_mirrors,
        custom_mirrors,
        local_mirrors,
        gentoo_mirrors,
        distdir,
        ro_distdirs,
        pkgdir,
        gpg_dir,
        // Portage feature tokens; passthrough.
        features: _,
        emerge_default_opts,
        sets,
        updates,
        repo_updates,
        warnings,
    } = cfg;

    // 1. Never serialize GnuPG dirs.
    *gpg_dir = None;

    // 2. Sanitize repos (URLs, OpenPGP key path, sync_user, location).
    // Phase 1 never executes sync, so clear all sync extra opts fail-closed.
    let mut used_repo_slugs = BTreeSet::new();
    for (idx, repo) in repos.iter_mut().enumerate() {
        sanitize_repo_config(repo, idx, &mut used_repo_slugs, scrubber, raw_paths);
    }

    // 3. Sanitize binrepos (URLs + optional local cache path).
    let mut used_binrepo_slugs = BTreeSet::new();
    for (idx, br) in binrepos.iter_mut().enumerate() {
        sanitize_binrepo_config(br, idx, &mut used_binrepo_slugs, scrubber, raw_paths);
    }

    // 4. Redact URLs and local `file://` / bare paths across all mirror lists.
    for (idx, url) in gentoo_mirrors.iter_mut().enumerate() {
        *url = sanitize_uri_or_local(url, &format!("gentoo-mirror-{idx}"), scrubber, raw_paths);
    }
    for (idx, url) in local_mirrors.iter_mut().enumerate() {
        *url = sanitize_uri_or_local(url, &format!("local-mirror-{idx}"), scrubber, raw_paths);
    }
    for (name, urls) in custom_mirrors {
        let safe_name = sanitize_path_segment(name);
        for (idx, url) in urls.iter_mut().enumerate() {
            *url = sanitize_uri_or_local(
                url,
                &format!("custom-{safe_name}-{idx}"),
                scrubber,
                raw_paths,
            );
        }
    }
    for (name, urls) in thirdparty_mirrors {
        let safe_name = sanitize_path_segment(name);
        for (idx, url) in urls.iter_mut().enumerate() {
            *url = sanitize_uri_or_local(
                url,
                &format!("thirdparty-{safe_name}-{idx}"),
                scrubber,
                raw_paths,
            );
        }
    }

    // 5. Fail-closed allowlist filtering across all config variable maps.
    filter_var_map(make_globals, dynamic_expand, scrubber, raw_paths);
    filter_var_map(make_conf, dynamic_expand, scrubber, raw_paths);
    filter_var_map(env_overrides, dynamic_expand, scrubber, raw_paths);
    filter_var_map(vars, dynamic_expand, scrubber, raw_paths);
    for env_map in env_files.values_mut() {
        filter_var_map(env_map, dynamic_expand, scrubber, raw_paths);
    }
    for chain_maps in env_file_chains.values_mut() {
        for env_map in chain_maps {
            filter_var_map(env_map, dynamic_expand, scrubber, raw_paths);
        }
    }
    let differing_chains: Vec<Vec<String>> = env_file_chains
        .iter()
        .filter_map(|(files, maps)| {
            let standalone: Vec<BTreeMap<String, String>> = files
                .iter()
                .filter_map(|f| env_files.get(f).cloned())
                .collect();
            (*maps != standalone).then(|| files.clone())
        })
        .collect();
    env_file_chains.retain(|files, _| {
        differing_chains
            .iter()
            .any(|k| k == files || is_subsequence(k, files))
    });
    for (idx, profile) in profiles.iter_mut().enumerate() {
        sanitize_profile_node(profile, idx, dynamic_expand, scrubber, raw_paths);
    }
    for rule in repo_rules {
        sanitize_repo_profile_rules(rule, dynamic_expand, scrubber, raw_paths);
    }
    for tok in emerge_default_opts {
        *tok = scrubber.scrub_text(tok);
    }

    // 6. Normalize host-local root/storage/set paths when `!raw_paths`.
    if !raw_paths {
        *config_root = PathBuf::from("/");
        *root = PathBuf::from(scrubber.logical_root);
        *broot = broot.as_ref().map(|_| scrubber.logical_broot.clone());
        if is_non_empty_eprefix(eprefix) {
            *eprefix = scrubber.logical_eprefix.to_owned();
        } else {
            eprefix.clear();
        }
        *distdir = PathBuf::from("/distfiles");
        *pkgdir = PathBuf::from("/binpkgs");
        *ro_distdirs = (0..ro_distdirs.len())
            .map(|i| PathBuf::from(format!("/ro-distfiles/{i}")))
            .collect();
    }

    // 7. Scrub embedded URLs and leaked host path prefixes from sets & warnings.
    sanitize_package_sets(sets, scrubber, raw_paths);
    sanitize_repo_updates(updates);
    for u in repo_updates.values_mut() {
        sanitize_repo_updates(u);
    }
    for w in warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_repo_config(
    repo: &mut RepoConfig,
    idx: usize,
    used_repo_slugs: &mut BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let RepoConfig {
        name,
        location,
        // Pure repo metadata/policy flags (no URLs, credentials, or host paths); passthrough.
        priority: _,
        masters: _,
        eclass_overrides: _,
        aliases: _,
        cache_formats: _,
        auto_sync: _,
        profile_formats: _,
        profile_eapi_when_unspecified: _,
        eapis_banned: _,
        sync_type: _,
        sync_uri,
        sync_depth: _,
        clone_depth: _,
        sync_git_verify_commit_signature: _,
        sync_openpgp_key_path,
        sync_rsync_verify_metamanifest: _,
        sync_rsync_extra_opts,
        sync_git_clone_extra_opts,
        sync_git_pull_extra_opts,
        sync_user,
        volatile: _,
        sync_hooks_only_on_change: _,
        usepkg_exclude: _,
        usepkg_include: _,
    } = repo;

    let slug = unique_slug(name, idx, used_repo_slugs);
    *sync_openpgp_key_path = None;
    *sync_user = None;
    if let Some(uri) = sync_uri.as_mut() {
        *uri = sanitize_uri_or_local(uri, &format!("repo-{slug}"), scrubber, raw_paths);
    }
    sync_rsync_extra_opts.clear();
    sync_git_clone_extra_opts.clear();
    sync_git_pull_extra_opts.clear();
    if !raw_paths {
        *location = PathBuf::from(format!("/repos/{slug}"));
    }
}

fn sanitize_binrepo_config(
    br: &mut BinrepoConfig,
    idx: usize,
    used_binrepo_slugs: &mut BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let BinrepoConfig {
        name,
        sync_uri,
        location,
        // Priority, signature policy, freeze toggle, and atom filters; passthrough.
        priority: _,
        verify_signature: _,
        frozen: _,
        getbinpkg_exclude: _,
        getbinpkg_include: _,
    } = br;

    let slug = unique_slug(name, idx, used_binrepo_slugs);
    *sync_uri = sanitize_uri_or_local(sync_uri, &format!("binrepo-{slug}"), scrubber, raw_paths);
    if !raw_paths && location.is_some() {
        *location = Some(PathBuf::from(format!("/binhosts/{slug}")));
    }
}

fn sanitize_profile_node(
    profile: &mut ProfileNode,
    idx: usize,
    dynamic_expand: &BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let ProfileNode {
        path,
        // PMS profile metadata & atom/USE rules (no URLs or host paths); passthrough.
        eapi: _,
        repo: _,
        profile_formats: _,
        allow_repo_deps: _,
        allow_build_id: _,
        is_user_profile: _,
        user_config: _,
        make_defaults,
        packages: _,
        package_provided: _,
        package_mask: _,
        package_unmask: _,
        package_use: _,
        use_stable: _,
        package_use_stable: _,
        package_use_mask: _,
        package_use_force: _,
        package_use_stable_mask: _,
        package_use_stable_force: _,
        package_keywords: _,
        package_accept_keywords: _,
        package_license: _,
        use_mask: _,
        use_force: _,
        use_stable_mask: _,
        use_stable_force: _,
    } = profile;

    filter_var_map(make_defaults, dynamic_expand, scrubber, raw_paths);
    if !raw_paths {
        *path = PathBuf::from(format!("/profiles/{idx}"));
    }
}

fn sanitize_repo_profile_rules(
    rule: &mut RepoProfileRules,
    dynamic_expand: &BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let RepoProfileRules {
        // Repo profile metadata & atom/USE rules; passthrough.
        repo: _,
        eapi: _,
        allow_repo_deps: _,
        allow_build_id: _,
        make_defaults,
        package_mask: _,
        package_unmask: _,
        use_mask: _,
        use_force: _,
        use_stable_mask: _,
        use_stable_force: _,
        package_use: _,
        use_stable: _,
        package_use_stable: _,
        package_use_mask: _,
        package_use_force: _,
        package_use_stable_mask: _,
        package_use_stable_force: _,
    } = rule;

    filter_var_map(make_defaults, dynamic_expand, scrubber, raw_paths);
}

fn sanitize_package_sets(sets: &mut PackageSets, scrubber: &PathScrubber, raw_paths: bool) {
    // Raw `sets_conf` is unused in Phase 1; configured/multiset `fields` keep
    // strictly Phase-1 pure-evaluation keys (fail-closed against plugin secrets
    // and private host paths).
    let PackageSets {
        // Package atoms & set names; passthrough.
        system: _,
        profile: _,
        selected: _,
        selected_packages: _,
        world_sets: _,
        world_sets_atoms: _,
        preserved_rebuild,
        preserved_rebuild_error,
        // Static set atoms; passthrough.
        custom: _,
        custom_set_meta,
        sets_conf,
        configured_sets,
        multiset_configs,
    } = sets;

    if !raw_paths {
        for (name, meta) in custom_set_meta {
            sanitize_static_set_meta(name, meta, raw_paths);
        }
    }
    for entry in preserved_rebuild {
        sanitize_preserved_lib(entry, scrubber);
    }
    if let Some(err) = preserved_rebuild_error.as_mut() {
        *err = scrubber.scrub_text(err);
    }
    sets_conf.clear();
    for cs in configured_sets.values_mut() {
        sanitize_configured_set(cs, scrubber);
    }
    for ms in multiset_configs.values_mut() {
        sanitize_configured_set(ms, scrubber);
    }
}

fn sanitize_preserved_lib(entry: &mut PreservedLib, scrubber: &PathScrubber) {
    let PreservedLib {
        // `cat/pkg:slot`, CPV, and VDB counter; passthrough.
        key: _,
        cpv: _,
        counter: _,
        paths,
    } = entry;
    for p in paths {
        *p = scrubber.scrub_text(p);
    }
}

fn sanitize_static_set_meta(name: &str, meta: &mut StaticSetMeta, raw_paths: bool) {
    let StaticSetMeta {
        path,
        // Set flags & originating section name; passthrough.
        greedy: _,
        world_candidate: _,
        creator: _,
    } = meta;
    if !raw_paths {
        let safe = sanitize_path_segment(name);
        *path = PathBuf::from(format!("/etc/portage/sets/{safe}"));
    }
}

fn sanitize_configured_set(set: &mut ConfiguredSet, scrubber: &PathScrubber) {
    let ConfiguredSet {
        // Portage set class identifier; passthrough.
        class: _,
        fields,
    } = set;
    sanitize_set_fields(fields, scrubber);
}

fn sanitize_repo_updates(updates: &mut RepoUpdates) {
    let RepoUpdates {
        // Parsed PMS `move`/`slotmove` directives (`Cpn`/`DepAtom`/`Slot`); passthrough.
        entries: _,
    } = updates;
}

fn sanitize_set_fields(fields: &mut BTreeMap<String, String>, scrubber: &PathScrubber) {
    fields.retain(|k, _| is_allowlisted_set_field(k));
    for v in fields.values_mut() {
        *v = scrubber.scrub_text(v);
    }
}

fn is_allowlisted_set_field(key: &str) -> bool {
    matches!(
        key,
        "variable"
            | "includes"
            | "excludes"
            | "excludes_output"
            | "metadata-source"
            | "packages"
            | "category"
            | "categories"
            | "repository"
            | "only_visible"
            | "name_pattern"
            | "greedy"
            | "world-candidate"
            | "multiset"
            | "name"
    )
}

fn collect_dynamic_use_expand_vars(snap: &ResolveSnapshot) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut ingest = |map: &BTreeMap<String, String>| {
        for key in [
            "USE_EXPAND",
            "USE_EXPAND_UNPREFIXED",
            "USE_EXPAND_HIDDEN",
            "USE_EXPAND_IMPLICIT",
        ] {
            if let Some(raw) = map.get(key) {
                for tok in raw.split_whitespace() {
                    let clean = tok.trim_start_matches('-');
                    if !clean.is_empty() && !is_denied_var(clean) {
                        out.insert(clean.to_owned());
                    }
                }
            }
        }
    };
    ingest(&snap.config.make_globals);
    ingest(&snap.config.make_conf);
    ingest(&snap.config.env_overrides);
    ingest(&snap.config.vars);
    for m in snap.config.env_files.values() {
        ingest(m);
    }
    for chain in snap.config.env_file_chains.values() {
        for m in chain {
            ingest(m);
        }
    }
    for p in &snap.config.profiles {
        ingest(&p.make_defaults);
    }
    for r in &snap.config.repo_rules {
        ingest(&r.make_defaults);
    }
    ingest(&snap.binpkgs.propagated_header);
    out
}

fn filter_var_map(
    map: &mut BTreeMap<String, String>,
    dynamic_expand: &BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    map.retain(|k, _| !is_denied_var(k) && is_allowlisted_var(k, dynamic_expand));
    for (k, v) in map.iter_mut() {
        if !raw_paths && matches!(k.as_str(), "EPREFIX" | "PORTAGE_OVERRIDE_EPREFIX") {
            if is_non_empty_eprefix(v) {
                *v = scrubber.logical_eprefix.to_owned();
            } else {
                v.clear();
            }
        } else {
            *v = scrubber.scrub_text(v);
        }
    }
}

/// Fail-closed denylist checked BEFORE the allowlist (case-insensitive).
fn is_denied_var(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if upper == "PROXY" || upper.ends_with("_PROXY") {
        return true;
    }
    if matches!(
        upper.as_str(),
        "HOME"
            | "USER"
            | "SUDO_USER"
            | "LOGNAME"
            | "NETRC"
            | "GNUPGHOME"
            | "BINPKG_GPG_VERIFY_GPG_HOME"
            | "PORTAGE_GPG_DIR"
            | "PORTAGE_GPG_KEY"
            | "PORTAGE_GPG_SIGNING_COMMAND"
            | "TOKEN"
            | "KEY"
            | "SECRET"
            | "PASS"
            | "PASSWORD"
            | "PASSWD"
            | "AUTH"
            | "AUTHORIZATION"
            | "APIKEY"
            | "API_KEY"
            | "CREDENTIAL"
            | "CREDENTIALS"
    ) {
        return true;
    }
    if upper.starts_with("AWS_") || upper.starts_with("GITHUB_") || upper.starts_with("SSH_") {
        return true;
    }
    if upper.ends_with("_TOKEN")
        || upper.contains("_TOKEN_")
        || upper.ends_with("_KEY")
        || upper.contains("_KEY_")
        || upper.ends_with("_SECRET")
        || upper.contains("_SECRET_")
        || upper.contains("_PASS")
        || upper.contains("_AUTH")
        || upper.contains("APIKEY")
        || upper.contains("API_KEY")
        || upper.contains("CREDENTIAL")
    {
        return true;
    }
    false
}

/// Explicit allowlist of Portage solver variables safe to preserve in snapshots.
fn is_allowlisted_var(key: &str, dynamic_expand: &BTreeSet<String>) -> bool {
    if matches!(
        key,
        "USE"
            | "FEATURES"
            | "CHOST"
            | "PORTAGE_ARCHLIST"
            | "ARCH"
            | "ALLOW_TEST"
            | "EMERGE_DEFAULT_OPTS"
            | "INSTALL_MASK"
            | "PKG_INSTALL_MASK"
            | "EPREFIX"
            | "PORTAGE_OVERRIDE_EPREFIX"
            | "IUSE_IMPLICIT"
            | "PROFILE_ONLY_VARIABLES"
            | "ENV_UNSET"
            | "USE_ORDER"
            | "LD_LIBRARY_PATH"
            | "DEFAULT_ABI"
            | "MULTILIB_ABIS"
            | "ACCEPT_KEYWORDS"
            | "ACCEPT_LICENSE"
            | "ACCEPT_PROPERTIES"
            | "ACCEPT_RESTRICT"
            | "ACCEPT_CHOSTS"
            | "CONFIG_PROTECT"
            | "CONFIG_PROTECT_MASK"
            | "USE_EXPAND"
            | "USE_EXPAND_HIDDEN"
            | "USE_EXPAND_IMPLICIT"
            | "USE_EXPAND_UNPREFIXED"
            | "ABI"
    ) {
        return true;
    }
    if key.starts_with("USE_EXPAND_VALUES_")
        || key.starts_with("ABI_")
        || key.starts_with("CPU_FLAGS_")
        || key.starts_with("CHOST_")
    {
        return true;
    }
    dynamic_expand.contains(key)
}
