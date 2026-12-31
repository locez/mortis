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

#[path = "sanitize_paths.rs"]
mod paths;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use crate::config::{PortageConfig, is_subsequence};

use self::paths::{
    PathScrubber, is_non_empty_eprefix, sanitize_path_segment, sanitize_uri_or_local,
    scrub_pkg_uri_field, unique_slug,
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

    sanitize_config(&mut out.config, &dynamic_expand, &scrubber, opts.raw_paths);
    sanitize_repos(&mut out.repos, &scrubber, opts.raw_paths);
    sanitize_vdb(&mut out.vdb, &scrubber, opts.raw_paths);
    if let Some(broot_vdb) = out.broot_vdb.as_mut() {
        sanitize_vdb(broot_vdb, &scrubber, opts.raw_paths);
    }
    sanitize_binpkgs(&mut out.binpkgs, &dynamic_expand, &scrubber, opts.raw_paths);
    for atoms in out.expanded_sets.values_mut() {
        for atom in atoms {
            *atom = scrubber.scrub_text(atom);
        }
    }
    if let Some(elf) = out.elf_linkage.as_mut() {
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
    // 1. Never serialize GnuPG dirs.
    cfg.gpg_dir = None;

    // 2. Sanitize repos (URLs, OpenPGP key path, sync_user, location).
    // Phase 1 never executes sync, so clear all sync extra opts fail-closed.
    let mut used_repo_slugs = BTreeSet::new();
    for (idx, repo) in cfg.repos.iter_mut().enumerate() {
        let slug = unique_slug(&repo.name, idx, &mut used_repo_slugs);
        repo.sync_openpgp_key_path = None;
        repo.sync_user = None;
        if let Some(uri) = repo.sync_uri.as_mut() {
            *uri = sanitize_uri_or_local(uri, &format!("repo-{slug}"), scrubber, raw_paths);
        }
        repo.sync_rsync_extra_opts.clear();
        repo.sync_git_clone_extra_opts.clear();
        repo.sync_git_pull_extra_opts.clear();
        if !raw_paths {
            repo.location = PathBuf::from(format!("/repos/{slug}"));
        }
    }

    // 3. Sanitize binrepos (URLs + optional local cache path).
    let mut used_binrepo_slugs = BTreeSet::new();
    for (idx, br) in cfg.binrepos.iter_mut().enumerate() {
        let slug = unique_slug(&br.name, idx, &mut used_binrepo_slugs);
        br.sync_uri = sanitize_uri_or_local(
            &br.sync_uri,
            &format!("binrepo-{slug}"),
            scrubber,
            raw_paths,
        );
        if !raw_paths && br.location.is_some() {
            br.location = Some(PathBuf::from(format!("/binhosts/{slug}")));
        }
    }

    // 4. Redact URLs and local `file://` / bare paths across all mirror lists.
    for (idx, url) in cfg.gentoo_mirrors.iter_mut().enumerate() {
        *url = sanitize_uri_or_local(url, &format!("gentoo-mirror-{idx}"), scrubber, raw_paths);
    }
    for (idx, url) in cfg.local_mirrors.iter_mut().enumerate() {
        *url = sanitize_uri_or_local(url, &format!("local-mirror-{idx}"), scrubber, raw_paths);
    }
    for (name, urls) in &mut cfg.custom_mirrors {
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
    for (name, urls) in &mut cfg.thirdparty_mirrors {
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
    filter_var_map(&mut cfg.make_globals, dynamic_expand, scrubber, raw_paths);
    filter_var_map(&mut cfg.make_conf, dynamic_expand, scrubber, raw_paths);
    filter_var_map(&mut cfg.env_overrides, dynamic_expand, scrubber, raw_paths);
    filter_var_map(&mut cfg.vars, dynamic_expand, scrubber, raw_paths);
    for env_map in cfg.env_files.values_mut() {
        filter_var_map(env_map, dynamic_expand, scrubber, raw_paths);
    }
    for chain_maps in cfg.env_file_chains.values_mut() {
        for env_map in chain_maps {
            filter_var_map(env_map, dynamic_expand, scrubber, raw_paths);
        }
    }
    let differing_chains: Vec<Vec<String>> = cfg
        .env_file_chains
        .iter()
        .filter_map(|(files, maps)| {
            let standalone: Vec<BTreeMap<String, String>> = files
                .iter()
                .filter_map(|f| cfg.env_files.get(f).cloned())
                .collect();
            (*maps != standalone).then(|| files.clone())
        })
        .collect();
    cfg.env_file_chains.retain(|files, _| {
        differing_chains
            .iter()
            .any(|k| k == files || is_subsequence(k, files))
    });
    for (idx, profile) in cfg.profiles.iter_mut().enumerate() {
        filter_var_map(
            &mut profile.make_defaults,
            dynamic_expand,
            scrubber,
            raw_paths,
        );
        if !raw_paths {
            profile.path = PathBuf::from(format!("/profiles/{idx}"));
        }
    }
    for rule in &mut cfg.repo_rules {
        filter_var_map(&mut rule.make_defaults, dynamic_expand, scrubber, raw_paths);
    }
    for tok in &mut cfg.emerge_default_opts {
        *tok = scrubber.scrub_text(tok);
    }

    // 6. Normalize host-local root/storage/set paths when `!raw_paths`.
    if !raw_paths {
        cfg.config_root = PathBuf::from("/");
        cfg.root = PathBuf::from(scrubber.logical_root);
        cfg.broot = cfg.broot.as_ref().map(|_| scrubber.logical_broot.clone());
        if is_non_empty_eprefix(&cfg.eprefix) {
            cfg.eprefix = scrubber.logical_eprefix.to_owned();
        } else {
            cfg.eprefix.clear();
        }
        cfg.distdir = PathBuf::from("/distfiles");
        cfg.pkgdir = PathBuf::from("/binpkgs");
        cfg.ro_distdirs = (0..cfg.ro_distdirs.len())
            .map(|i| PathBuf::from(format!("/ro-distfiles/{i}")))
            .collect();
        for (name, meta) in &mut cfg.sets.custom_set_meta {
            let safe = sanitize_path_segment(name);
            meta.path = PathBuf::from(format!("/etc/portage/sets/{safe}"));
        }
    }

    // 7. Scrub embedded URLs and leaked host path prefixes from sets & warnings.
    // Raw `sets_conf` is unused in Phase 1; configured/multiset `fields` keep
    // strictly Phase-1 pure-evaluation keys (fail-closed against plugin secrets
    // and private host paths).
    for entry in &mut cfg.sets.preserved_rebuild {
        for p in &mut entry.paths {
            *p = scrubber.scrub_text(p);
        }
    }
    if let Some(err) = cfg.sets.preserved_rebuild_error.as_mut() {
        *err = scrubber.scrub_text(err);
    }
    cfg.sets.sets_conf.clear();
    for cs in cfg.sets.configured_sets.values_mut() {
        sanitize_set_fields(&mut cs.fields, scrubber);
    }
    for ms in cfg.sets.multiset_configs.values_mut() {
        sanitize_set_fields(&mut ms.fields, scrubber);
    }
    for w in &mut cfg.warnings {
        *w = scrubber.scrub_text(w);
    }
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

fn sanitize_repos(repos: &mut crate::cache::RepoIndex, scrubber: &PathScrubber, raw_paths: bool) {
    for pkg in &mut repos.packages {
        scrub_pkg_uri_field(&mut pkg.src_uri, scrubber, raw_paths);
        scrub_pkg_uri_field(&mut pkg.homepage, scrubber, raw_paths);
    }
    if !raw_paths {
        for items in repos.uncached_by_cpn.values_mut() {
            for item in items {
                let logical_loc = scrubber.repo_location(&item.repo).unwrap_or_else(|| {
                    PathBuf::from(format!("/repos/{}", sanitize_path_segment(&item.repo)))
                });
                item.ebuild_path = logical_loc
                    .join(&item.cpv.category)
                    .join(&item.cpv.package)
                    .join(format!("{}.ebuild", item.cpv.pf()));
                item.repo_location = logical_loc;
            }
        }
    }
    for w in &mut repos.warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_vdb(vdb: &mut crate::vdb::VdbIndex, scrubber: &PathScrubber, raw_paths: bool) {
    for pkg in &mut vdb.packages {
        scrub_pkg_uri_field(&mut pkg.homepage, scrubber, raw_paths);
    }
    for w in &mut vdb.warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_binpkgs(
    binpkgs: &mut crate::packages::BinpkgIndex,
    dynamic_expand: &BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    for (idx, pkg) in binpkgs.packages.iter_mut().enumerate() {
        if let Some(uri) = pkg.base_uri.as_mut() {
            let slug = pkg
                .binhost
                .as_deref()
                .map(|h| format!("binrepo-{}", sanitize_path_segment(h)))
                .unwrap_or_else(|| format!("binpkg-{idx}"));
            *uri = sanitize_uri_or_local(uri, &slug, scrubber, raw_paths);
        }
        if !raw_paths && pkg.path.is_absolute() {
            let scrubbed = scrubber.scrub_text(&pkg.path.to_string_lossy());
            let candidate = PathBuf::from(&scrubbed);
            if candidate == pkg.path {
                // Unknown absolute host path: fall back to logical `/binpkgs/<file>`.
                let fname = pkg
                    .path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("pkg.gpkg.tar");
                pkg.path = PathBuf::from(format!("/binpkgs/{fname}"));
            } else {
                pkg.path = candidate;
            }
        }
    }
    filter_var_map(
        &mut binpkgs.propagated_header,
        dynamic_expand,
        scrubber,
        raw_paths,
    );
    for w in &mut binpkgs.warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_elf(elf: &mut super::elf::ElfLinkageSnapshot, scrubber: &PathScrubber) {
    for pkg in &mut elf.packages {
        for entry in &mut pkg.needed_entries {
            entry.filename = scrubber.scrub_text(&entry.filename);
            for rp in &mut entry.runpaths {
                *rp = scrubber.scrub_text(rp);
            }
        }
    }
    for d in &mut elf.default_lib_dirs {
        *d = scrubber.scrub_text(d);
    }
    let old_map = std::mem::take(&mut elf.canonical_dirs);
    for (k, v) in old_map {
        let sk = scrubber.scrub_text(&k);
        let sv = scrubber.scrub_text(&v);
        if sk != sv {
            elf.canonical_dirs.insert(sk, sv);
        }
    }
    for target in &mut elf.preserved_libs {
        target.dir = scrubber.scrub_text(&target.dir);
    }
    let old_objs = std::mem::take(&mut elf.preserved_obj_paths);
    elf.preserved_obj_paths = old_objs
        .into_iter()
        .map(|p| scrubber.scrub_text(&p))
        .collect();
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
