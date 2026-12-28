//! Post-sync package catalog diff computation (`SyncDiffSummary`) and
//! Portage-style human diff rendering for `mortis sync` and
//! `mortis upgrade --sync`.
//!
//! Captures the pre-sync baseline strictly read-only from existing repository
//! snapshots (`load_repos_cached_summary`) so zero extra snapshot files are
//! written to disk, then loads the post-sync summary, VDB, binary packages,
//! `@world`, and `UseEvaluator` in parallel via `std::thread::scope`.

use std::collections::{BTreeMap, HashMap};

use mortis_plan::{SyncDiffSummary, SyncRemovedInstalled, SyncUpgradableEntry};
use mortis_store::cache::{
    PortageHydrator, RepoIndex, RepoPkg, diff_repo_indexes, load_repos_cached_summary,
    load_repos_summary,
};
use mortis_store::config::{LoadOptions, PortageConfig, RepoConfig};
use mortis_store::packages::{BinpkgIndex, load_binpkgs};
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::{VdbIndex, VdbPkg, load_vdb};

use crate::args::Verbosity;
use crate::completions::{split_atom_op, split_pf};
use crate::output::Style;

/// Maximum `Upgradable` and `Removed while installed` rows rendered in
/// `Verbosity::Normal` before truncating with a `-v` hint.
pub(crate) const NORMAL_DIFF_ROW_LIMIT: usize = 15;

/// Verbose note text recorded by `sync_one_repo` when `warm_repo_snapshot`
/// writes or refreshes a repository's snapshot.
pub(crate) const WARMED_SNAPSHOT_NOTE: &str = "warmed md5-cache snapshot";

/// Parsed `@world` atom matcher indexed by `category/package`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct WorldEntry {
    base_slot: Option<String>,
    subslot: Option<String>,
    repo: Option<String>,
}

/// Read-only capture of the pre-sync repository catalog baseline from existing
/// valid repository snapshot file(s) ONLY.
///
/// Returns `None` on first-ever sync (missing cache), when caching is disabled,
/// or when any existing `md5-cache` repo lacks a fresh snapshot.
pub(crate) fn capture_pre_sync_baseline(
    load_opts: &LoadOptions,
    eprefix: &str,
    configured: &[RepoConfig],
) -> Option<RepoIndex> {
    let repos: Vec<RepoConfig> = configured
        .iter()
        .filter(|r| r.location.is_dir())
        .cloned()
        .collect();
    if repos.is_empty() {
        return None;
    }
    let pre_config = PortageConfig {
        config_root: load_opts.config_root.clone(),
        root: load_opts.root.clone(),
        eprefix: eprefix.to_owned(),
        repos,
        ..PortageConfig::default()
    };
    load_repos_cached_summary(&pre_config)
}

/// Computes the post-sync [`SyncDiffSummary`] against an in-memory `before`
/// baseline by loading post-sync repository summary metadata, VDB, binpkgs,
/// `UseEvaluator`, and `@world` in parallel.
///
/// Degrades gracefully to `None` if post-sync configuration or summary loading
/// fails so optional diff reporting never aborts `mortis sync`.
pub(crate) fn compute_post_sync_diff(
    before: &RepoIndex,
    load_opts: &LoadOptions,
) -> Option<SyncDiffSummary> {
    let opts = load_opts.clone().with_host_env();
    let config = PortageConfig::load(&opts).ok()?;

    let eroot = config.eroot();
    let (after_res, vdb_res, bin_res, eval, world_index) = std::thread::scope(|s| {
        let h_after = s.spawn(|| load_repos_summary(&config));
        let h_vdb = s.spawn(|| load_vdb(&eroot));
        let h_bin = s.spawn(|| load_binpkgs(&config));
        let h_eval = s.spawn(|| UseEvaluator::new(&config));
        let world_index = build_world_index(&config.sets.selected_packages, &config.sets.selected);
        (
            h_after.join().expect("repo summary thread panicked"),
            h_vdb.join().expect("vdb loader thread panicked"),
            h_bin.join().expect("binpkg loader thread panicked"),
            h_eval.join().expect("use evaluator thread panicked"),
            world_index,
        )
    });

    let mut after = after_res.ok()?;
    let vdb = vdb_res.unwrap_or_default();
    let binpkgs = bin_res.unwrap_or_default();
    after.hydrate_newer_than_vdb(&config, &vdb, &PortageHydrator);
    let repo_rank: HashMap<&str, usize> = config
        .repos
        .iter()
        .enumerate()
        .map(|(idx, r)| (r.name.as_str(), idx))
        .collect();

    Some(build_sync_diff_summary(
        before,
        &after,
        &vdb,
        &binpkgs,
        &eval,
        &world_index,
        &repo_rank,
    ))
}

/// Returns `true` when `diff` contains no upgradable packages, no removed
/// installed packages, and no catalog tree changes.
pub(crate) fn is_diff_empty(diff: &SyncDiffSummary) -> bool {
    diff.upgradable.is_empty()
        && diff.removed_installed.is_empty()
        && diff.added_cpns.is_empty()
        && diff.removed_cpns.is_empty()
        && diff.updated_cpns.is_empty()
}

fn build_world_index(
    selected_packages: &[String],
    selected: &[String],
) -> HashMap<String, Vec<WorldEntry>> {
    let mut index: HashMap<String, Vec<WorldEntry>> = HashMap::new();
    for raw in selected_packages.iter().chain(selected.iter()) {
        if let Some((cpn, entry)) = parse_world_entry(raw) {
            let bucket = index.entry(cpn).or_default();
            if !bucket.contains(&entry) {
                bucket.push(entry);
            }
        }
    }
    index
}

fn parse_world_entry(raw: &str) -> Option<(String, WorldEntry)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('@') {
        return None;
    }
    let (op, rest) = split_atom_op(trimmed);
    let rest = rest.split('[').next().unwrap_or(rest);
    let (rest, repo) = match rest.split_once("::") {
        Some((head, r)) if !r.is_empty() => (head, Some(r.to_owned())),
        _ => (rest, None),
    };
    let (core, base_slot, subslot) = match rest.split_once(':') {
        Some((head, raw_slot)) => {
            let clean = raw_slot.trim_end_matches(['=', '*']);
            if clean.is_empty() {
                (head, None, None)
            } else if let Some((s, sub)) = clean.split_once('/') {
                (head, Some(s.to_owned()), Some(sub.to_owned()))
            } else {
                (head, Some(clean.to_owned()), None)
            }
        }
        None => (rest, None, None),
    };
    let (cat, pkg) = core.split_once('/')?;
    if cat.is_empty() || pkg.is_empty() {
        return None;
    }
    let pn = if op.is_empty() {
        pkg
    } else {
        split_pf(pkg).map_or(pkg, |(p, _)| p)
    };
    Some((
        format!("{cat}/{pn}"),
        WorldEntry {
            base_slot,
            subslot,
            repo,
        },
    ))
}

fn is_in_world(
    world_index: &HashMap<String, Vec<WorldEntry>>,
    cpn: &str,
    installed: &VdbPkg,
    available: &RepoPkg,
) -> bool {
    let Some(entries) = world_index.get(cpn) else {
        return false;
    };
    entries.iter().any(|entry| {
        let slot_ok = entry
            .base_slot
            .as_deref()
            .is_none_or(|s| installed.slot.slot == s)
            && entry.subslot.as_deref().is_none_or(|sub| {
                installed.slot.effective_subslot() == sub
                    || available.slot.effective_subslot() == sub
            });
        let repo_ok = entry.repo.as_deref().is_none_or(|r| {
            (!installed.repo.is_empty() && installed.repo == r) || available.repo == r
        });
        slot_ok && repo_ok
    })
}

fn index_has_cpn(index: &RepoIndex, pkg: &VdbPkg) -> bool {
    index
        .by_cpn
        .get(&pkg.cpn)
        .is_some_and(|idxs| !idxs.is_empty())
        || index
            .uncached_by_cpn
            .get(&pkg.cpn)
            .is_some_and(|items| !items.is_empty())
}

fn build_sync_diff_summary(
    before: &RepoIndex,
    after: &RepoIndex,
    vdb: &VdbIndex,
    binpkgs: &BinpkgIndex,
    eval: &UseEvaluator,
    world_index: &HashMap<String, Vec<WorldEntry>>,
    repo_rank: &HashMap<&str, usize>,
) -> SyncDiffSummary {
    let tree_diff = diff_repo_indexes(before, after);

    // Group installed packages by `(cpn, base_slot)`, keeping highest installed per slot.
    let mut highest_by_slot: BTreeMap<(&str, &str, &str), &VdbPkg> = BTreeMap::new();
    for pkg in &vdb.packages {
        let key = (
            pkg.cpn.category.as_str(),
            pkg.cpn.package.as_str(),
            pkg.slot.slot.as_str(),
        );
        highest_by_slot
            .entry(key)
            .and_modify(|cur| {
                if pkg.cpv.version > cur.cpv.version
                    || (pkg.cpv.version == cur.cpv.version && pkg.counter > cur.counter)
                {
                    *cur = pkg;
                }
            })
            .or_insert(pkg);
    }

    let mut upgradable = Vec::new();
    for installed in highest_by_slot.values() {
        let mut best: Option<&RepoPkg> = None;
        for cand in after.get(&installed.cpn) {
            if cand.slot.slot != installed.slot.slot {
                continue;
            }
            let meta = PkgMeta::from(cand);
            if eval.check_mask(&meta).is_some() || eval.check_keywords(&meta).is_err() {
                continue;
            }
            let replace = match best {
                None => true,
                Some(cur) => {
                    cand.cpv.version.cmp(&cur.cpv.version).then_with(|| {
                        let c_rank = repo_rank.get(cand.repo.as_str()).copied().unwrap_or(0);
                        let cur_rank = repo_rank.get(cur.repo.as_str()).copied().unwrap_or(0);
                        c_rank
                            .cmp(&cur_rank)
                            .then_with(|| {
                                (cand.repo == installed.repo).cmp(&(cur.repo == installed.repo))
                            })
                            .then_with(|| cand.repo.cmp(&cur.repo))
                    }) == std::cmp::Ordering::Greater
                }
            };
            if replace {
                best = Some(cand);
            }
        }

        if let Some(avail) = best
            && avail.cpv.version > installed.cpv.version
        {
            let cpn = installed.cpn.to_string();
            let has_binpkg = binpkgs
                .get(&avail.cpn)
                .any(|b| b.cpv == avail.cpv && b.slot.slot == avail.slot.slot);
            let in_world = is_in_world(world_index, &cpn, installed, avail);
            upgradable.push(SyncUpgradableEntry {
                cpn,
                slot: installed.slot.to_string(),
                installed_version: installed.cpv.version.to_string(),
                available_version: avail.cpv.version.to_string(),
                installed_repo: installed.repo.clone(),
                available_repo: avail.repo.clone(),
                has_binpkg,
                in_world,
            });
        }
    }

    upgradable.sort_by(|a, b| {
        b.in_world
            .cmp(&a.in_world)
            .then_with(|| a.cpn.cmp(&b.cpn))
            .then_with(|| a.slot.cmp(&b.slot))
    });

    let mut removed_installed: Vec<SyncRemovedInstalled> = vdb
        .packages
        .iter()
        .filter(|pkg| !index_has_cpn(after, pkg))
        .map(|pkg| SyncRemovedInstalled {
            cpn: pkg.cpn.to_string(),
            version: pkg.cpv.version.to_string(),
            slot: pkg.slot.to_string(),
            repo: pkg.repo.clone(),
        })
        .collect();
    removed_installed.sort_by(|a, b| {
        a.cpn
            .cmp(&b.cpn)
            .then_with(|| a.slot.cmp(&b.slot))
            .then_with(|| a.version.cmp(&b.version))
            .then_with(|| a.repo.cmp(&b.repo))
    });

    SyncDiffSummary {
        upgradable,
        removed_installed,
        added_cpns: tree_diff
            .added_cpns
            .into_iter()
            .map(|c| c.to_string())
            .collect(),
        removed_cpns: tree_diff
            .removed_cpns
            .into_iter()
            .map(|c| c.to_string())
            .collect(),
        updated_cpns: tree_diff
            .updated_cpns
            .into_iter()
            .map(|c| c.to_string())
            .collect(),
    }
}

fn display_pkg_with_slot(cpn: &str, slot: &str) -> String {
    let base_slot = slot.split('/').next().unwrap_or(slot);
    if !base_slot.is_empty() && base_slot != "0" {
        format!("{cpn}:{base_slot}")
    } else {
        cpn.to_owned()
    }
}

/// Renders the human-readable `Changes since last sync:` block with Gentoo ANSI
/// colors gated by `style`.
///
/// Returns `None` under `Verbosity::Quiet` or when `diff` is completely empty.
pub(crate) fn format_sync_diff(
    diff: &SyncDiffSummary,
    verbosity: Verbosity,
    style: Style,
) -> Option<String> {
    if verbosity == Verbosity::Quiet || is_diff_empty(diff) {
        return None;
    }

    let verbose = verbosity == Verbosity::Verbose;
    let shown_upg = if verbose {
        &diff.upgradable[..]
    } else {
        &diff.upgradable[..diff.upgradable.len().min(NORMAL_DIFF_ROW_LIMIT)]
    };
    let shown_rem = if verbose {
        &diff.removed_installed[..]
    } else {
        &diff.removed_installed[..diff.removed_installed.len().min(NORMAL_DIFF_ROW_LIMIT)]
    };

    let upg_labels: Vec<String> = shown_upg
        .iter()
        .map(|e| display_pkg_with_slot(&e.cpn, &e.slot))
        .collect();
    let rem_labels: Vec<String> = shown_rem
        .iter()
        .map(|e| display_pkg_with_slot(&e.cpn, &e.slot))
        .collect();
    let pkg_w = upg_labels
        .iter()
        .chain(&rem_labels)
        .map(String::len)
        .max()
        .unwrap_or(0);
    let ver_w = shown_upg
        .iter()
        .map(|e| e.installed_version.len() + 4 + e.available_version.len())
        .max()
        .unwrap_or(0);

    let mut lines = Vec::new();
    lines.push(style.paint("1", "Changes since last sync:"));

    if !diff.upgradable.is_empty() {
        let total = diff.upgradable.len();
        let world_count = diff.upgradable.iter().filter(|e| e.in_world).count();
        let counts = if world_count > 0 {
            format!("({total} installed, {world_count} @world):")
        } else {
            format!("({total} installed):")
        };
        lines.push(format!("  {} {counts}", style.paint("32;1", "Upgradable")));

        for (entry, label) in shown_upg.iter().zip(&upg_labels) {
            let marker = if entry.in_world {
                style.paint("32;1", "*")
            } else {
                " ".to_owned()
            };
            let pkg_styled = style.paint(if entry.in_world { "32;1" } else { "32" }, label);
            let pkg_pad = " ".repeat(pkg_w.saturating_sub(label.len()) + 2);
            let ver_len = entry.installed_version.len() + 4 + entry.available_version.len();
            let ver_styled = format!(
                "{} {} {}",
                style.paint("2", &entry.installed_version),
                style.paint("2", "->"),
                style.paint("36;1", &entry.available_version),
            );

            let mut row = format!("    {marker} {pkg_styled}{pkg_pad}{ver_styled}");
            let mut tags = Vec::new();
            if entry.has_binpkg {
                tags.push(style.paint("35;1", "[bin]"));
            }
            if entry.in_world {
                tags.push(style.paint("36;1", "[@world]"));
            }
            if !tags.is_empty() {
                let ver_pad = " ".repeat(ver_w.saturating_sub(ver_len) + 2);
                row.push_str(&ver_pad);
                row.push_str(&tags.join("  "));
            }
            lines.push(row);
        }

        if diff.upgradable.len() > shown_upg.len() {
            let more = diff.upgradable.len() - shown_upg.len();
            lines.push(format!(
                "      {}",
                style.paint("2", &format!("... and {more} more (use -v to show all)"))
            ));
        }
    }

    if !diff.removed_installed.is_empty() {
        lines.push(format!(
            "  {} ({}):",
            style.paint("33;1", "Removed while installed"),
            diff.removed_installed.len()
        ));
        let bang = style.paint("33;1", "!");
        for (entry, label) in shown_rem.iter().zip(&rem_labels) {
            let pkg_pad = " ".repeat(pkg_w.saturating_sub(label.len()) + 2);
            let ver_repo = if entry.repo.is_empty() {
                style.paint("33", &entry.version)
            } else {
                format!(
                    "{}{}",
                    style.paint("33", &entry.version),
                    style.paint("2", &format!("::{}", entry.repo))
                )
            };
            lines.push(format!(
                "    {bang} {}{pkg_pad}{ver_repo}  {}",
                style.paint("1", label),
                style.paint("2", "(no longer in any repo)"),
            ));
        }
        if diff.removed_installed.len() > shown_rem.len() {
            let more = diff.removed_installed.len() - shown_rem.len();
            lines.push(format!(
                "      {}",
                style.paint("2", &format!("... and {more} more (use -v to show all)"))
            ));
        }
    }

    let mut delta_parts = Vec::new();
    if !diff.added_cpns.is_empty() {
        let n = diff.added_cpns.len();
        let noun = if n == 1 { "package" } else { "packages" };
        delta_parts.push(style.paint("32;1", &format!("+{n} new {noun}")));
    }
    if !diff.removed_cpns.is_empty() {
        let n = diff.removed_cpns.len();
        delta_parts.push(style.paint("31;1", &format!("-{n} removed")));
    }
    if !diff.updated_cpns.is_empty() {
        let n = diff.updated_cpns.len();
        delta_parts.push(style.paint("36", &format!("{n} updated")));
    }
    if !delta_parts.is_empty() {
        let mut delta_line = format!(
            "  {} {}",
            style.paint("1", "Tree delta:"),
            delta_parts.join(", ")
        );
        if !verbose {
            delta_line.push_str(&format!(
                "  {}",
                style.paint("2", "(run `mortis sync -v` for full list)")
            ));
        }
        lines.push(delta_line);
    }

    if verbose {
        if !diff.added_cpns.is_empty() {
            lines.push(format!(
                "  {} ({}):",
                style.paint("32;1", "Added"),
                diff.added_cpns.len()
            ));
            let plus = style.paint("32;1", "+");
            for cpn in &diff.added_cpns {
                lines.push(format!("    {plus} {cpn}"));
            }
        }
        if !diff.removed_cpns.is_empty() {
            lines.push(format!(
                "  {} ({}):",
                style.paint("31;1", "Removed"),
                diff.removed_cpns.len()
            ));
            let minus = style.paint("31;1", "-");
            for cpn in &diff.removed_cpns {
                lines.push(format!("    {minus} {cpn}"));
            }
        }
    }

    Some(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::Path;

    use super::*;
    use crate::sync::tests::SyncFixture;

    fn write_md5(repo: &Path, cat: &str, pf: &str, slot: &str, keywords: &str) {
        let dir = repo.join("metadata/md5-cache").join(cat);
        fs::create_dir_all(&dir).unwrap();
        fs::write(
            dir.join(pf),
            format!(
                "EAPI=8\nSLOT={slot}\nKEYWORDS={keywords}\nDESCRIPTION=test {pf}\n_md5_=00000000000000000000000000000000\n"
            ),
        )
        .unwrap();
    }

    fn write_vdb(root: &Path, cat: &str, pf: &str, slot: &str, repo: &str, counter: u64) {
        let dir = root.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("EAPI"), "8\n").unwrap();
        fs::write(dir.join("SLOT"), format!("{slot}\n")).unwrap();
        fs::write(dir.join("repository"), format!("{repo}\n")).unwrap();
        fs::write(dir.join("COUNTER"), format!("{counter}\n")).unwrap();
    }

    #[test]
    fn compute_diff_ranks_world_slots_binpkgs_masks_keywords_and_removed_installed() {
        let fx = SyncFixture::new("diff-unit");
        let repo_before = fx.path("repo-before");
        let repo_after = fx.path("repo-after");
        let pkgdir = fx.path("binpkgs");
        fs::create_dir_all(&pkgdir).unwrap();

        // Profile + make.conf accepting stable `amd64` and hard-masking `media-libs/mesa-25.0.0`.
        let prof = fx.path("etc/portage/make.profile");
        fs::create_dir_all(&prof).unwrap();
        fs::write(prof.join("eapi"), "8\n").unwrap();
        fs::write(
            prof.join("make.defaults"),
            "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
        )
        .unwrap();
        fs::write(
            fx.path("etc/portage/make.conf"),
            format!(
                "ACCEPT_KEYWORDS=\"amd64\"\nPKGDIR=\"{}\"\n",
                pkgdir.display()
            ),
        )
        .unwrap();
        fs::write(
            fx.path("etc/portage/package.mask"),
            "=media-libs/mesa-25.0.0\n",
        )
        .unwrap();

        // `@world` selects `sys-apps/ripgrep` and `dev-lang/python:3.12` (NOT `:3.11`).
        fs::create_dir_all(fx.path("var/lib/portage")).unwrap();
        fs::write(
            fx.path("var/lib/portage/world"),
            "# comment\nsys-apps/ripgrep\ndev-lang/python:3.12\n",
        )
        .unwrap();

        // Installed VDB packages.
        write_vdb(&fx.root, "dev-lang", "python-3.11.8", "3.11", "gentoo", 1);
        write_vdb(&fx.root, "dev-lang", "python-3.12.8", "3.12", "gentoo", 2);
        write_vdb(&fx.root, "sys-apps", "ripgrep-15.1.0", "0", "gentoo", 3);
        write_vdb(&fx.root, "dev-libs", "openssl-3.3.2", "0/3", "gentoo", 4);
        write_vdb(&fx.root, "media-libs", "mesa-24.3.3", "0", "gentoo", 5);
        write_vdb(&fx.root, "app-misc", "old-pkg-1.0.0", "0", "gentoo", 6);
        write_vdb(&fx.root, "app-misc", "ov-pkg-1.0.0", "0", "local", 7);

        // Local binpkg index has binary for `sys-apps/ripgrep-15.2.0` and `dev-libs/openssl-3.3.3`.
        fs::write(
            pkgdir.join("Packages"),
            "REPO: gentoo\n\n\
             CPV: sys-apps/ripgrep-15.2.0\nSLOT: 0\n\n\
             CPV: dev-libs/openssl-3.3.3\nSLOT: 0/3.3\n",
        )
        .unwrap();

        // Pre-sync repo catalog.
        for (cat, pf, slot, kw) in [
            ("dev-lang", "python-3.11.8", "3.11", "amd64"),
            ("dev-lang", "python-3.12.8", "3.12", "amd64"),
            ("sys-apps", "ripgrep-15.1.0", "0", "amd64"),
            ("dev-libs", "openssl-3.3.2", "0/3", "amd64"),
            ("media-libs", "mesa-24.3.3", "0", "amd64"),
            ("app-misc", "old-pkg-1.0.0", "0", "amd64"),
        ] {
            write_md5(&repo_before, cat, pf, slot, kw);
        }

        // Post-sync repo catalog:
        // - python:3.11 stays 3.11.8 (not upgradable), python:3.12 gains 3.12.9 (`@world`)
        // - ripgrep gains 15.2.0 (`@world`, `[bin]`) AND unaccepted 16.0.0 (`~amd64`)
        // - openssl gains 3.3.3 (`0/3.3` subslot bump, `[bin]`, non-world)
        // - mesa gains 24.3.4 (stable) AND 25.0.0 (hard-masked)
        // - old-pkg is removed completely
        // - new-pkg is added
        // - local overlay has uncached `app-misc/ov-pkg-1.0.0.ebuild` (NOT removed!)
        for (cat, pf, slot, kw) in [
            ("dev-lang", "python-3.11.8", "3.11", "amd64"),
            ("dev-lang", "python-3.12.8", "3.12", "amd64"),
            ("dev-lang", "python-3.12.9", "3.12", "amd64"),
            ("sys-apps", "ripgrep-15.1.0", "0", "amd64"),
            ("sys-apps", "ripgrep-15.2.0", "0", "amd64"),
            ("sys-apps", "ripgrep-16.0.0", "0", "~amd64"),
            ("dev-libs", "openssl-3.3.2", "0/3", "amd64"),
            ("dev-libs", "openssl-3.3.3", "0/3.3", "amd64"),
            ("media-libs", "mesa-24.3.3", "0", "amd64"),
            ("media-libs", "mesa-24.3.4", "0", "amd64"),
            ("media-libs", "mesa-25.0.0", "0", "amd64"),
            ("app-misc", "new-pkg-1.0.0", "0", "amd64"),
        ] {
            write_md5(&repo_after, cat, pf, slot, kw);
        }

        let overlay = fx.path("repo-local");
        let ov_dir = overlay.join("app-misc/ov-pkg");
        fs::create_dir_all(&ov_dir).unwrap();
        fs::write(ov_dir.join("ov-pkg-1.0.0.ebuild"), "EAPI=8\nSLOT=0\n").unwrap();

        fx.write_repos_conf(
            "repos.conf",
            &format!(
                "[DEFAULT]\nmain-repo = gentoo\n\n\
                 [gentoo]\nlocation = {}\n\n\
                 [local]\nlocation = {}\npriority = 50\n",
                repo_before.display(),
                overlay.display(),
            ),
        );
        let load_opts = LoadOptions {
            config_root: fx.root.clone(),
            root: fx.root.clone(),
            repo_overrides: Vec::new(),
            env_overrides: BTreeMap::new(),
        };
        let cfg_before = PortageConfig::load(&load_opts).unwrap();
        let before = load_repos_summary(&cfg_before).unwrap();

        fx.write_repos_conf(
            "repos.conf",
            &format!(
                "[DEFAULT]\nmain-repo = gentoo\n\n\
                 [gentoo]\nlocation = {}\n\n\
                 [local]\nlocation = {}\npriority = 50\n",
                repo_after.display(),
                overlay.display(),
            ),
        );
        let summary = compute_post_sync_diff(&before, &load_opts).expect("diff summary");

        assert_eq!(
            summary.upgradable,
            vec![
                SyncUpgradableEntry {
                    cpn: "dev-lang/python".into(),
                    slot: "3.12".into(),
                    installed_version: "3.12.8".into(),
                    available_version: "3.12.9".into(),
                    installed_repo: "gentoo".into(),
                    available_repo: "gentoo".into(),
                    has_binpkg: false,
                    in_world: true,
                },
                SyncUpgradableEntry {
                    cpn: "sys-apps/ripgrep".into(),
                    slot: "0".into(),
                    installed_version: "15.1.0".into(),
                    available_version: "15.2.0".into(),
                    installed_repo: "gentoo".into(),
                    available_repo: "gentoo".into(),
                    has_binpkg: true,
                    in_world: true,
                },
                SyncUpgradableEntry {
                    cpn: "dev-libs/openssl".into(),
                    slot: "0/3".into(),
                    installed_version: "3.3.2".into(),
                    available_version: "3.3.3".into(),
                    installed_repo: "gentoo".into(),
                    available_repo: "gentoo".into(),
                    has_binpkg: true,
                    in_world: false,
                },
                SyncUpgradableEntry {
                    cpn: "media-libs/mesa".into(),
                    slot: "0".into(),
                    installed_version: "24.3.3".into(),
                    available_version: "24.3.4".into(),
                    installed_repo: "gentoo".into(),
                    available_repo: "gentoo".into(),
                    has_binpkg: false,
                    in_world: false,
                },
            ]
        );
        assert_eq!(
            summary.removed_installed,
            vec![SyncRemovedInstalled {
                cpn: "app-misc/old-pkg".into(),
                version: "1.0.0".into(),
                slot: "0".into(),
                repo: "gentoo".into(),
            }]
        );
        assert_eq!(summary.added_cpns, vec!["app-misc/new-pkg"]);
        assert_eq!(summary.removed_cpns, vec!["app-misc/old-pkg"]);
        assert_eq!(
            summary.updated_cpns,
            vec![
                "dev-lang/python",
                "dev-libs/openssl",
                "media-libs/mesa",
                "sys-apps/ripgrep",
            ]
        );
    }

    #[test]
    fn format_sync_diff_handles_quiet_empty_truncation_verbose_and_ansi_gating() {
        assert_eq!(
            format_sync_diff(
                &SyncDiffSummary::default(),
                Verbosity::Normal,
                Style::new(false)
            ),
            None
        );

        let mut many_upg = Vec::new();
        for i in 0..17 {
            many_upg.push(SyncUpgradableEntry {
                cpn: format!("app-misc/pkg-{i:02}"),
                slot: if i == 0 { "3.12".into() } else { "0".into() },
                installed_version: "1.0".into(),
                available_version: "2.0".into(),
                installed_repo: "gentoo".into(),
                available_repo: "gentoo".into(),
                has_binpkg: i < 2,
                in_world: i < 2,
            });
        }
        let summary = SyncDiffSummary {
            upgradable: many_upg,
            removed_installed: vec![SyncRemovedInstalled {
                cpn: "app-misc/old-pkg".into(),
                version: "1.0.0".into(),
                slot: "0".into(),
                repo: "gentoo".into(),
            }],
            added_cpns: vec!["app-misc/new-a".into(), "app-misc/new-b".into()],
            removed_cpns: vec!["app-misc/old-pkg".into()],
            updated_cpns: vec!["app-misc/pkg-00".into()],
        };

        // Quiet suppresses output completely.
        assert_eq!(
            format_sync_diff(&summary, Verbosity::Quiet, Style::new(true)),
            None
        );

        // Normal mode truncates at 15, emits zero escapes when plain, and shows `-v` hint.
        let normal = format_sync_diff(&summary, Verbosity::Normal, Style::new(false)).unwrap();
        assert!(!normal.contains('\x1b'), "ANSI leak in plain:\n{normal}");
        assert!(normal.contains("Upgradable (17 installed, 2 @world):"));
        assert!(normal.contains("* app-misc/pkg-00:3.12"));
        assert!(normal.contains("[bin]  [@world]"));
        assert!(normal.contains("... and 2 more (use -v to show all)"));
        assert!(!normal.contains("app-misc/pkg-16"));
        assert!(normal.contains("Removed while installed (1):"));
        assert!(normal.contains("! app-misc/old-pkg"));
        assert!(normal.contains("1.0.0::gentoo  (no longer in any repo)"));
        assert!(normal.contains(
            "Tree delta: +2 new packages, -1 removed, 1 updated  (run `mortis sync -v` for full list)"
        ));
        assert!(!normal.contains("Added (2):"));

        // Verbose mode shows all 17 upgradable entries + Added/Removed lists, without `-v` hint.
        let verbose = format_sync_diff(&summary, Verbosity::Verbose, Style::new(false)).unwrap();
        assert!(!verbose.contains('\x1b'));
        assert!(verbose.contains("app-misc/pkg-16"));
        assert!(!verbose.contains("... and "));
        assert!(!verbose.contains("run `mortis sync -v`"));
        assert!(verbose.contains("Added (2):\n    + app-misc/new-a\n    + app-misc/new-b"));
        assert!(verbose.contains("Removed (1):\n    - app-misc/old-pkg"));

        // Color mode emits ANSI escapes.
        let colored = format_sync_diff(&summary, Verbosity::Normal, Style::new(true)).unwrap();
        assert!(colored.contains("\x1b["));

        // Empty subsections are omitted cleanly.
        let delta_only = SyncDiffSummary {
            added_cpns: vec!["app-misc/solo".into()],
            ..SyncDiffSummary::default()
        };
        let rendered_delta =
            format_sync_diff(&delta_only, Verbosity::Normal, Style::new(false)).unwrap();
        assert!(!rendered_delta.contains("Upgradable"));
        assert!(!rendered_delta.contains("Removed while installed"));
        assert!(rendered_delta.contains("Tree delta: +1 new package"));
    }
}
