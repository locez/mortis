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

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::config::PortageConfig;
use crate::sys::redact::{sanitize_url_for_snapshot, scrub_embedded_urls};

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
    sanitize_vdb(&mut out.vdb, &scrubber);
    if let Some(broot_vdb) = out.broot_vdb.as_mut() {
        sanitize_vdb(broot_vdb, &scrubber);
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
    // 1. Never serialize GnuPG dirs or raw `/etc/portage/env/*` file contents.
    cfg.gpg_dir = None;
    cfg.env_file_sources.clear();

    // 2. Sanitize repos (URLs, sync opts, OpenPGP key path, sync_user, location).
    let mut used_repo_slugs = BTreeSet::new();
    for (idx, repo) in cfg.repos.iter_mut().enumerate() {
        let slug = unique_slug(&repo.name, idx, &mut used_repo_slugs);
        repo.sync_openpgp_key_path = None;
        repo.sync_user = None;
        if let Some(uri) = repo.sync_uri.as_mut() {
            *uri = sanitize_uri_or_local(uri, &format!("repo-{slug}"), scrubber, raw_paths);
        }
        sanitize_sync_opts(&mut repo.sync_rsync_extra_opts, scrubber);
        sanitize_sync_opts(&mut repo.sync_git_clone_extra_opts, scrubber);
        sanitize_sync_opts(&mut repo.sync_git_pull_extra_opts, scrubber);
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
    filter_var_map(&mut cfg.env_expand_map, dynamic_expand, scrubber, raw_paths);
    for env_map in cfg.env_files.values_mut() {
        filter_var_map(env_map, dynamic_expand, scrubber, raw_paths);
    }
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
        if !cfg.eprefix.trim().is_empty() {
            cfg.eprefix = scrubber.logical_eprefix.to_owned();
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
    for entry in &mut cfg.sets.preserved_rebuild {
        for p in &mut entry.paths {
            *p = scrubber.scrub_text(p);
        }
    }
    if let Some(err) = cfg.sets.preserved_rebuild_error.as_mut() {
        *err = scrubber.scrub_text(err);
    }
    for section in cfg.sets.sets_conf.values_mut() {
        for v in section.values_mut() {
            *v = scrubber.scrub_text(v);
        }
    }
    for cs in cfg.sets.configured_sets.values_mut() {
        for v in cs.fields.values_mut() {
            *v = scrubber.scrub_text(v);
        }
    }
    for ms in cfg.sets.multiset_configs.values_mut() {
        for v in ms.fields.values_mut() {
            *v = scrubber.scrub_text(v);
        }
    }
    for w in &mut cfg.warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_repos(repos: &mut crate::cache::RepoIndex, scrubber: &PathScrubber, raw_paths: bool) {
    for pkg in &mut repos.packages {
        if pkg.src_uri.contains("://") {
            pkg.src_uri = scrub_embedded_urls(&pkg.src_uri);
        }
        if pkg.homepage.contains("://") {
            pkg.homepage = scrub_embedded_urls(&pkg.homepage);
        }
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

fn sanitize_vdb(vdb: &mut crate::vdb::VdbIndex, scrubber: &PathScrubber) {
    for pkg in &mut vdb.packages {
        if pkg.homepage.contains("://") {
            pkg.homepage = scrub_embedded_urls(&pkg.homepage);
        }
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

fn sanitize_uri_or_local(
    raw: &str,
    slug: &str,
    scrubber: &PathScrubber,
    raw_paths: bool,
) -> String {
    let scrubbed = scrubber.scrub_text(&sanitize_url_for_snapshot(raw));
    if raw_paths {
        return scrubbed;
    }
    let trimmed = scrubbed.trim();
    if trimmed.len() >= 7 && trimmed[..7].eq_ignore_ascii_case("file://") {
        return format!("file:///redacted-local/{slug}");
    }
    if !trimmed.contains("://")
        && (trimmed.starts_with('/') || trimmed.starts_with("./") || trimmed.starts_with("../"))
    {
        return format!("/redacted-local/{slug}");
    }
    scrubbed
}

fn is_sensitive_sync_value(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("extraheader")
        || lower.contains("credential.")
        || lower.contains("sshcommand")
        || lower.contains("cookiefile")
        || lower.contains("askpass")
        || lower.contains("sslkey")
        || lower.contains("password=")
        || lower.contains("token=")
        || lower.contains("secret=")
        || lower.contains("auth=")
        || lower.contains("bearer")
}

fn sanitize_sync_opts(opts: &mut Vec<String>, scrubber: &PathScrubber) {
    let raw = std::mem::take(opts);
    let mut cleaned = Vec::with_capacity(raw.len());
    let mut i = 0usize;
    while i < raw.len() {
        let opt = &raw[i];
        let lower = opt.to_ascii_lowercase();

        // Flag + value pair that always carries auth/SSH/header secrets.
        if matches!(
            lower.as_str(),
            "--password-file" | "-e" | "--rsh" | "--header"
        ) {
            i += if i + 1 < raw.len() { 2 } else { 1 };
            continue;
        }

        // Attached `--flag=val` or `-e<cmd>` forms for auth/SSH/header flags.
        if lower.starts_with("--password-file=")
            || lower.starts_with("--rsh=")
            || lower.starts_with("--header=")
            || (lower.starts_with("-e") && opt.len() > 2 && !lower.starts_with("--"))
        {
            i += 1;
            continue;
        }

        // Git `-c <key=val>` / `--config <key=val>` pair: keep or drop BOTH together.
        if lower == "-c" || lower == "--config" {
            if let Some(next) = raw.get(i + 1) {
                if !is_sensitive_sync_value(next) {
                    cleaned.push(opt.clone());
                    cleaned.push(scrubber.scrub_text(next));
                }
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }

        // Attached `-c<key=val>` or `--config=<key=val>` form.
        if let Some(rest) = opt
            .strip_prefix("-c")
            .filter(|r| !r.is_empty() && !opt.starts_with("--"))
            .or_else(|| opt.strip_prefix("--config="))
        {
            if !is_sensitive_sync_value(rest) {
                cleaned.push(scrubber.scrub_text(opt));
            }
            i += 1;
            continue;
        }

        if is_sensitive_sync_value(opt) {
            i += 1;
            continue;
        }

        cleaned.push(scrubber.scrub_text(opt));
        i += 1;
    }
    *opts = cleaned;
}

fn collect_dynamic_use_expand_vars(snap: &ResolveSnapshot) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut ingest = |map: &BTreeMap<String, String>| {
        for key in ["USE_EXPAND", "USE_EXPAND_UNPREFIXED"] {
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
        if !raw_paths
            && matches!(k.as_str(), "EPREFIX" | "PORTAGE_OVERRIDE_EPREFIX")
            && !v.trim().is_empty()
        {
            *v = scrubber.logical_eprefix.to_owned();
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
    ) {
        return true;
    }
    if key.starts_with("ACCEPT_")
        || key.starts_with("USE_EXPAND")
        || key.starts_with("ABI")
        || key.starts_with("CPU_FLAGS_")
        || key.starts_with("CONFIG_PROTECT")
        || key.starts_with("CHOST_")
    {
        return true;
    }
    dynamic_expand.contains(key)
}

struct PathScrubber {
    raw_paths: bool,
    logical_root: &'static str,
    logical_eprefix: &'static str,
    logical_broot: PathBuf,
    repo_logical_paths: BTreeMap<String, PathBuf>,
    /// `(host_prefix, logical_replacement)` sorted longest-prefix-first.
    replacements: Vec<(String, String)>,
}

impl PathScrubber {
    fn from_snapshot(snap: &ResolveSnapshot, raw_paths: bool) -> Self {
        let cfg = &snap.config;
        let cross_root = is_cross_root(cfg) || snap.broot_vdb.is_some();
        let logical_root = if cross_root { "/target-root" } else { "/" };
        let has_eprefix = !cfg.eprefix.trim().is_empty()
            || cfg
                .vars
                .get("EPREFIX")
                .is_some_and(|v| !v.trim().is_empty())
            || cfg
                .env_overrides
                .get("PORTAGE_OVERRIDE_EPREFIX")
                .is_some_and(|v| !v.trim().is_empty());
        let logical_eprefix = if has_eprefix { "/eprefix" } else { "" };
        let logical_broot = if cross_root {
            PathBuf::from("/broot")
        } else if !logical_eprefix.is_empty() {
            PathBuf::from(logical_eprefix)
        } else {
            PathBuf::from("/")
        };

        let mut repo_logical_paths = BTreeMap::new();
        let mut replacements: Vec<(String, String)> = Vec::new();

        let mut push_path = |host: &Path, replacement: String| {
            let s = normalize_prefix_str(host);
            if s.len() > 1 {
                replacements.push((s, replacement));
            }
        };

        let mut used_repo_slugs = BTreeSet::new();
        for (idx, repo) in cfg.repos.iter().enumerate() {
            let slug = unique_slug(&repo.name, idx, &mut used_repo_slugs);
            let logical = format!("/repos/{slug}");
            repo_logical_paths.insert(repo.name.clone(), PathBuf::from(&logical));
            push_path(&repo.location, logical);
            if let Some(key_path) = repo.sync_openpgp_key_path.as_deref() {
                push_path(key_path, "<redacted-key-path>".to_owned());
            }
        }

        let mut used_binrepo_slugs = BTreeSet::new();
        for (idx, br) in cfg.binrepos.iter().enumerate() {
            if let Some(loc) = br.location.as_deref() {
                let slug = unique_slug(&br.name, idx, &mut used_binrepo_slugs);
                push_path(loc, format!("/binhosts/{slug}"));
            }
        }

        if let Some(gpg) = cfg.gpg_dir.as_deref() {
            push_path(gpg, "<redacted-gpg-dir>".to_owned());
        }
        push_path(&cfg.distdir, "/distfiles".to_owned());
        push_path(&cfg.pkgdir, "/binpkgs".to_owned());
        for (idx, d) in cfg.ro_distdirs.iter().enumerate() {
            push_path(d, format!("/ro-distfiles/{idx}"));
        }
        for (idx, p) in cfg.profiles.iter().enumerate() {
            push_path(&p.path, format!("/profiles/{idx}"));
        }
        for (name, meta) in &cfg.sets.custom_set_meta {
            push_path(
                &meta.path,
                format!("/etc/portage/sets/{}", sanitize_path_segment(name)),
            );
        }
        if let Some(broot) = cfg.broot.as_deref() {
            push_path(broot, logical_broot.to_string_lossy().into_owned());
        }
        if !cfg.eprefix.trim().is_empty() {
            push_path(Path::new(cfg.eprefix.trim()), "/eprefix".to_owned());
        }
        for map in [
            &cfg.env_overrides,
            &cfg.vars,
            &cfg.make_conf,
            &cfg.make_globals,
        ] {
            for key in ["EPREFIX", "PORTAGE_OVERRIDE_EPREFIX"] {
                if let Some(ep) = map.get(key).map(|s| s.trim()).filter(|s| s.len() > 1) {
                    push_path(Path::new(ep), "/eprefix".to_owned());
                }
            }
        }
        push_path(&cfg.root, logical_root.to_owned());
        push_path(&cfg.config_root, "/".to_owned());

        // Also scrub `$HOME` from config maps AND ambient process environment.
        for map in [&cfg.env_overrides, &cfg.vars, &cfg.make_conf] {
            if let Some(home) = map.get("HOME").map(|s| s.trim()).filter(|s| s.len() > 1) {
                push_path(Path::new(home), "/home/redacted".to_owned());
            }
        }
        if !raw_paths
            && let Ok(home) = std::env::var("HOME")
            && home.trim().len() > 1
        {
            push_path(Path::new(home.trim()), "/home/redacted".to_owned());
        }

        // Longest host prefix first so nested paths match before their parent.
        replacements.sort_by(|a, b| b.0.len().cmp(&a.0.len()).then_with(|| a.0.cmp(&b.0)));
        replacements.dedup_by(|a, b| a.0 == b.0);

        Self {
            raw_paths,
            logical_root,
            logical_eprefix,
            logical_broot,
            repo_logical_paths,
            replacements,
        }
    }

    fn repo_location(&self, repo_name: &str) -> Option<PathBuf> {
        self.repo_logical_paths.get(repo_name).cloned()
    }

    fn scrub_text(&self, raw: &str) -> String {
        let mut s = scrub_embedded_urls(raw);
        if self.raw_paths || self.replacements.is_empty() {
            return s;
        }
        for (host, logical) in &self.replacements {
            if !s.contains(host.as_str()) {
                continue;
            }
            s = replace_path_prefix(&s, host, logical);
        }
        s
    }
}

fn replace_path_prefix(text: &str, host: &str, logical: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(pos) = rest.find(host) {
        out.push_str(&rest[..pos]);
        let after = &rest[pos + host.len()..];
        let boundary_ok = after.is_empty()
            || matches!(
                after.as_bytes()[0],
                b'/' | b':'
                    | b' '
                    | b'\t'
                    | b'\n'
                    | b'\r'
                    | b'\''
                    | b'"'
                    | b')'
                    | b']'
                    | b','
                    | b';'
            );
        if boundary_ok {
            if logical == "/" && after.starts_with('/') {
                // Avoid collapsing `/host/etc` into `//etc`.
            } else {
                out.push_str(logical);
            }
        } else {
            out.push_str(host);
        }
        rest = after;
    }
    out.push_str(rest);
    out
}

fn normalize_prefix_str(path: &Path) -> String {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn normalize_abs(path: &Path) -> PathBuf {
    let raw = path.to_string_lossy();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return PathBuf::from("/");
    }
    let mut out = PathBuf::new();
    for comp in Path::new(trimmed).components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            Component::Normal(seg) => out.push(seg),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

fn is_cross_root(config: &PortageConfig) -> bool {
    let eroot = normalize_abs(&config.eroot());
    if let Some(explicit) = config
        .broot
        .as_deref()
        .filter(|p| !p.as_os_str().is_empty())
    {
        return normalize_abs(explicit) != eroot;
    }
    if normalize_abs(&config.root) == Path::new("/") {
        return false;
    }
    let broot = if let Some(host_ep) = config
        .env_overrides
        .get("PORTAGE_OVERRIDE_EPREFIX")
        .map(|s| s.trim().trim_matches('/'))
        .filter(|s| !s.is_empty())
    {
        normalize_abs(&Path::new("/").join(host_ep))
    } else {
        PathBuf::from("/")
    };
    eroot != broot
}

fn sanitize_path_segment(raw: &str) -> String {
    let s: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() || s == "." || s == ".." {
        "unnamed".to_owned()
    } else {
        s
    }
}

fn unique_slug(raw: &str, idx: usize, used: &mut BTreeSet<String>) -> String {
    let base = sanitize_path_segment(raw);
    if used.insert(base.clone()) {
        return base;
    }
    let alt = format!("{base}-{idx}");
    used.insert(alt.clone());
    alt
}
