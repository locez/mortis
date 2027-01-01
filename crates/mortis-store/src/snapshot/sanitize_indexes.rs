//! Exhaustive snapshot sanitization for [`RepoIndex`], [`VdbIndex`],
//! [`BinpkgIndex`], and [`ElfLinkageSnapshot`] (and their nested entries).
//!
//! Every helper binds every struct field explicitly without `..` so adding a
//! new field to any index or package struct fails compilation until it is
//! explicitly sanitized or documented as passthrough.

use std::collections::BTreeSet;
use std::path::PathBuf;

use crate::cache::{RepoIndex, RepoPkg, UncachedEbuild};
use crate::elf::NeededEntry;
use crate::packages::{BinpkgEntry, BinpkgIndex};
use crate::vdb::{VdbIndex, VdbPkg};

use super::super::elf::{ElfLinkageSnapshot, PkgElfSnapshot, PreservedLibTarget};
use super::filter_var_map;
use super::paths::{
    PathScrubber, sanitize_path_segment, sanitize_uri_or_local, scrub_pkg_uri_field,
};

pub(super) fn sanitize_repos(repos: &mut RepoIndex, scrubber: &PathScrubber, raw_paths: bool) {
    repos.sanitize_with(|packages, uncached_by_cpn, warnings| {
        for pkg in packages {
            sanitize_repo_pkg(pkg, scrubber, raw_paths);
        }
        if !raw_paths {
            for items in uncached_by_cpn.values_mut() {
                for item in items {
                    sanitize_uncached_ebuild(item, scrubber);
                }
            }
        }
        for w in warnings {
            *w = scrubber.scrub_text(w);
        }
    });
}

fn sanitize_repo_pkg(pkg: &mut RepoPkg, scrubber: &PathScrubber, raw_paths: bool) {
    let RepoPkg {
        // Pure ebuild PMS metadata (no host paths or credentials); passthrough.
        cpv: _,
        cpn: _,
        repo: _,
        eapi: _,
        slot: _,
        keywords: _,
        iuse: _,
        depend: _,
        rdepend: _,
        bdepend: _,
        idepend: _,
        pdepend: _,
        src_uri,
        license: _,
        description: _,
        homepage,
        required_use: _,
        restrict: _,
        properties: _,
        defined_phases: _,
        ebuild_md5: _,
    } = pkg;
    scrub_pkg_uri_field(src_uri, scrubber, raw_paths);
    scrub_pkg_uri_field(homepage, scrubber, raw_paths);
}

fn sanitize_uncached_ebuild(item: &mut UncachedEbuild, scrubber: &PathScrubber) {
    let UncachedEbuild {
        repo,
        repo_location,
        cpv,
        ebuild_path,
    } = item;
    let logical_loc = scrubber
        .repo_location(repo)
        .unwrap_or_else(|| PathBuf::from(format!("/repos/{}", sanitize_path_segment(repo))));
    *ebuild_path = logical_loc
        .join(&cpv.category)
        .join(&cpv.package)
        .join(format!("{}.ebuild", cpv.pf()));
    *repo_location = logical_loc;
}

pub(super) fn sanitize_vdb(vdb: &mut VdbIndex, scrubber: &PathScrubber, raw_paths: bool) {
    let VdbIndex {
        packages,
        // Derived lookup map (`Cpn -> indices`); passthrough.
        by_cpn: _,
        warnings,
    } = vdb;
    for pkg in packages {
        sanitize_vdb_pkg(pkg, scrubber, raw_paths);
    }
    for w in warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_vdb_pkg(pkg: &mut VdbPkg, scrubber: &PathScrubber, raw_paths: bool) {
    let VdbPkg {
        // Installed PMS VDB metadata (no host paths or credentials); passthrough.
        cpv: _,
        cpn: _,
        slot: _,
        eapi: _,
        repo: _,
        depend: _,
        rdepend: _,
        bdepend: _,
        idepend: _,
        pdepend: _,
        license: _,
        description: _,
        homepage,
        keywords: _,
        use_enabled: _,
        iuse: _,
        iuse_effective: _,
        chost: _,
        counter: _,
        build_time: _,
        build_id: _,
        binpkg_md5: _,
        size: _,
        defined_phases: _,
        restrict: _,
        properties: _,
    } = pkg;
    scrub_pkg_uri_field(homepage, scrubber, raw_paths);
}

pub(super) fn sanitize_binpkgs(
    binpkgs: &mut BinpkgIndex,
    dynamic_expand: &BTreeSet<String>,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let BinpkgIndex {
        packages,
        // Derived lookup map (`Cpn -> indices`); passthrough.
        by_cpn: _,
        // SHA-256 hex digests keyed by package index; passthrough.
        user_patches: _,
        propagated_header,
        warnings,
    } = binpkgs;
    for (idx, pkg) in packages.iter_mut().enumerate() {
        sanitize_binpkg_entry(pkg, idx, scrubber, raw_paths);
    }
    filter_var_map(propagated_header, dynamic_expand, scrubber, raw_paths);
    for w in warnings {
        *w = scrubber.scrub_text(w);
    }
}

fn sanitize_binpkg_entry(
    pkg: &mut BinpkgEntry,
    idx: usize,
    scrubber: &PathScrubber,
    raw_paths: bool,
) {
    let BinpkgEntry {
        // Binary package metadata, digests, and PMS dep/USE strings; passthrough.
        cpv: _,
        cpn: _,
        slot: _,
        build_id: _,
        build_time: _,
        mtime: _,
        size: _,
        digests: _,
        path,
        base_uri,
        cross_origin_uri: _,
        binhost,
        is_remote: _,
        verify_signature: _,
        chost: _,
        repo: _,
        eapi: _,
        keywords: _,
        iuse: _,
        iuse_effective: _,
        use_enabled: _,
        rdepend: _,
        idepend: _,
        pdepend: _,
        depend: _,
        bdepend: _,
        license: _,
        restrict: _,
        properties: _,
        defined_phases: _,
    } = pkg;

    if let Some(uri) = base_uri.as_mut() {
        let slug = binhost
            .as_deref()
            .map(|h| format!("binrepo-{}", sanitize_path_segment(h)))
            .unwrap_or_else(|| format!("binpkg-{idx}"));
        *uri = sanitize_uri_or_local(uri, &slug, scrubber, raw_paths);
    }
    if !raw_paths && path.is_absolute() {
        let scrubbed = scrubber.scrub_text(&path.to_string_lossy());
        let candidate = PathBuf::from(&scrubbed);
        if candidate == *path {
            // Unknown absolute host path: fall back to logical `/binpkgs/<file>`.
            let fname = path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("pkg.gpkg.tar");
            *path = PathBuf::from(format!("/binpkgs/{fname}"));
        } else {
            *path = candidate;
        }
    }
}

pub(super) fn sanitize_elf(elf: &mut ElfLinkageSnapshot, scrubber: &PathScrubber) {
    let ElfLinkageSnapshot {
        packages,
        default_lib_dirs,
        canonical_dirs,
        preserved_libs,
        preserved_obj_paths,
    } = elf;

    for pkg in packages {
        sanitize_pkg_elf_snapshot(pkg, scrubber);
    }
    for d in default_lib_dirs {
        *d = scrubber.scrub_text(d);
    }
    let old_map = std::mem::take(canonical_dirs);
    for (k, v) in old_map {
        let sk = scrubber.scrub_text(&k);
        let sv = scrubber.scrub_text(&v);
        if sk != sv {
            canonical_dirs.insert(sk, sv);
        }
    }
    for target in preserved_libs {
        sanitize_preserved_lib_target(target, scrubber);
    }
    let old_objs = std::mem::take(preserved_obj_paths);
    *preserved_obj_paths = old_objs
        .into_iter()
        .map(|p| scrubber.scrub_text(&p))
        .collect();
}

fn sanitize_pkg_elf_snapshot(pkg: &mut PkgElfSnapshot, scrubber: &PathScrubber) {
    let PkgElfSnapshot {
        needed_entries,
        // `(abi, soname)` tuples; passthrough.
        fallback_provides: _,
        fallback_needs: _,
    } = pkg;
    for entry in needed_entries {
        sanitize_needed_entry(entry, scrubber);
    }
}

fn sanitize_needed_entry(entry: &mut NeededEntry, scrubber: &PathScrubber) {
    let NeededEntry {
        // ELF arch, soname, needed sonames, and multilib category; passthrough.
        arch: _,
        filename,
        soname: _,
        runpaths,
        needed: _,
        multilib_category: _,
    } = entry;
    *filename = scrubber.scrub_text(filename);
    for rp in runpaths {
        *rp = scrubber.scrub_text(rp);
    }
}

fn sanitize_preserved_lib_target(target: &mut PreservedLibTarget, scrubber: &PathScrubber) {
    let PreservedLibTarget {
        // Multilib ABI and soname; passthrough.
        abi: _,
        soname: _,
        dir,
    } = target;
    *dir = scrubber.scrub_text(dir);
}
