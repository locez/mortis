//! Lazy VDB `CONTENTS` file-owner scanner mirroring Portage `OwnerSet`
//! (`@module-rebuild`, `@x11-module-rebuild`) with merged-usr symlink aliasing.

use std::path::Path;

use crate::config::join_under;
use crate::contents::{
    MAX_CONTENTS_FILE_BYTES, MERGED_USR_DIRS, OwnerAliases, extract_contents_path,
};
use crate::read_file_capped;

use super::{VdbIndex, VdbPkg};

/// Lazily scans `<root>/var/db/pkg/<cat>/<pf>/CONTENTS` across installed
/// packages in `vdb` and returns packages owning at least one path matching
/// `include_globs` while owning no path matching `exclude_globs`.
///
/// Mirrors Portage `OwnerSet` semantics (e.g. `@module-rebuild` with
/// `files = /lib/modules`, `exclude-files = /usr/src/linux*`, and
/// `@x11-module-rebuild` with `files = /usr/lib*/xorg/modules`,
/// `exclude-files = /usr/bin/Xorg`):
/// - Never invoked by [`super::load_vdb`]; reads `CONTENTS` strictly on demand.
/// - Parses `dir`, `obj`, `sym`, `fif`, and `dev` lines while preserving spaces
///   in file paths.
/// - Matches exact paths or descendants on `/` segment boundaries (so
///   `/lib/modules` matches `/lib/modules/6.12/zfs.ko` but NOT
///   `/lib/modules-load.d/zfs.conf`).
/// - Handles merged-usr aliasing (`/lib` <-> `/usr/lib`, `/lib64` <->
///   `/usr/lib64`, `/bin` <-> `/usr/bin`, `/sbin` <-> `/usr/sbin`).
/// - Returns matching packages in deterministic `vdb.packages` order.
pub fn vdb_packages_owning<'a>(
    root: &Path,
    vdb: &'a VdbIndex,
    include_globs: &[&str],
    exclude_globs: &[&str],
) -> Vec<&'a VdbPkg> {
    vdb_packages_owning_inner(root, root, vdb, include_globs, exclude_globs, true)
}

/// Prefix-aware [`vdb_packages_owning`] separating `root` (`ROOT`) from
/// `eroot` (`EROOT = ROOT + EPREFIX`). Strips `EPREFIX` from `CONTENTS` paths
/// before matching `EROOT`-relative `OwnerSet` globs (such as `/lib/modules` or
/// `/usr/lib*/xorg/modules`) and detects merged-usr aliases inside `eroot`.
pub fn vdb_packages_owning_in_eroot<'a>(
    root: &Path,
    eroot: &Path,
    vdb: &'a VdbIndex,
    include_globs: &[&str],
    exclude_globs: &[&str],
) -> Vec<&'a VdbPkg> {
    vdb_packages_owning_inner(root, eroot, vdb, include_globs, exclude_globs, false)
}

fn vdb_packages_owning_inner<'a>(
    root: &Path,
    eroot: &Path,
    vdb: &'a VdbIndex,
    include_globs: &[&str],
    exclude_globs: &[&str],
    allow_optional_eroot_strip: bool,
) -> Vec<&'a VdbPkg> {
    let includes: Vec<Vec<&str>> = include_globs
        .iter()
        .filter(|g| !g.trim().is_empty())
        .map(|g| split_path_segments(g))
        .collect();
    if includes.is_empty() || vdb.packages.is_empty() {
        return Vec::new();
    }
    let excludes: Vec<Vec<&str>> = exclude_globs
        .iter()
        .filter(|g| !g.trim().is_empty())
        .map(|g| split_path_segments(g))
        .collect();

    let vdb_root = join_under(eroot, "var/db/pkg");
    let aliases = OwnerAliases::detect(eroot);
    let explicit_eprefix = derive_eprefix_segments(root, eroot);
    let optional_prefix: Vec<String> =
        if explicit_eprefix.is_empty() && allow_optional_eroot_strip && eroot != Path::new("/") {
            eroot
                .to_string_lossy()
                .split('/')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()
        } else {
            Vec::new()
        };
    let eprefix_ctx = EprefixFilter {
        required: &explicit_eprefix,
        optional: &optional_prefix,
    };

    if vdb.packages.len() <= 32 {
        return vdb
            .packages
            .iter()
            .filter(|p| {
                pkg_matches_owner_rules(&vdb_root, p, &includes, &excludes, &aliases, &eprefix_ctx)
            })
            .collect();
    }

    let threads = std::thread::available_parallelism()
        .map(usize::from)
        .unwrap_or(1)
        .min(8)
        .min(vdb.packages.len());
    if threads <= 1 {
        return vdb
            .packages
            .iter()
            .filter(|p| {
                pkg_matches_owner_rules(&vdb_root, p, &includes, &excludes, &aliases, &eprefix_ctx)
            })
            .collect();
    }

    let chunk_size = vdb.packages.len().div_ceil(threads);
    let mut matched: Vec<&'a VdbPkg> = Vec::new();
    std::thread::scope(|s| {
        let handles: Vec<_> = vdb
            .packages
            .chunks(chunk_size)
            .map(|chunk| {
                let includes = &includes;
                let excludes = &excludes;
                let aliases = &aliases;
                let vdb_root = &vdb_root;
                let eprefix_ctx = &eprefix_ctx;
                s.spawn(move || {
                    chunk
                        .iter()
                        .filter(|p| {
                            pkg_matches_owner_rules(
                                vdb_root,
                                p,
                                includes,
                                excludes,
                                aliases,
                                eprefix_ctx,
                            )
                        })
                        .collect::<Vec<&'a VdbPkg>>()
                })
            })
            .collect();
        for h in handles {
            if let Ok(part) = h.join() {
                matched.extend(part);
            }
        }
    });
    matched
}

struct EprefixFilter<'a> {
    required: &'a [String],
    optional: &'a [String],
}

fn derive_eprefix_segments(root: &Path, eroot: &Path) -> Vec<String> {
    let root_segs: Vec<String> = root
        .to_string_lossy()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let eroot_segs: Vec<String> = eroot
        .to_string_lossy()
        .split('/')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if eroot_segs.len() > root_segs.len() && eroot_segs[..root_segs.len()] == root_segs[..] {
        eroot_segs[root_segs.len()..].to_vec()
    } else {
        Vec::new()
    }
}

fn pkg_matches_owner_rules(
    vdb_root: &Path,
    pkg: &VdbPkg,
    includes: &[Vec<&str>],
    excludes: &[Vec<&str>],
    aliases: &OwnerAliases,
    eprefix: &EprefixFilter<'_>,
) -> bool {
    let contents_path = vdb_root
        .join(&pkg.cpv.category)
        .join(pkg.cpv.pf())
        .join("CONTENTS");
    let Ok(bytes) = read_file_capped(&contents_path, MAX_CONTENTS_FILE_BYTES, "VDB CONTENTS")
    else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    contents_matches_owner_rules(&text, includes, excludes, aliases, eprefix)
}

fn contents_matches_owner_rules(
    text: &str,
    includes: &[Vec<&str>],
    excludes: &[Vec<&str>],
    aliases: &OwnerAliases,
    eprefix: &EprefixFilter<'_>,
) -> bool {
    let mut included = false;
    for raw_line in text.lines() {
        let Some(path) = extract_contents_path(raw_line) else {
            continue;
        };
        if !excludes.is_empty() && path_matches_any(path, excludes, aliases, eprefix) {
            return false;
        }
        if !included && path_matches_any(path, includes, aliases, eprefix) {
            if excludes.is_empty() {
                return true;
            }
            included = true;
        }
    }
    included
}

fn split_path_segments(path: &str) -> Vec<&str> {
    path.trim().split('/').filter(|s| !s.is_empty()).collect()
}

fn strip_prefix_segments<'a>(segs: &'a [&'a str], prefix: &[String]) -> Option<&'a [&'a str]> {
    if prefix.is_empty() || segs.len() < prefix.len() {
        return None;
    }
    if segs
        .iter()
        .zip(prefix.iter())
        .all(|(seg, pfx)| *seg == pfx.as_str())
    {
        Some(&segs[prefix.len()..])
    } else {
        None
    }
}

fn path_matches_any(
    path: &str,
    patterns: &[Vec<&str>],
    aliases: &OwnerAliases,
    eprefix: &EprefixFilter<'_>,
) -> bool {
    let all_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let segs: &[&str] = if !eprefix.required.is_empty() {
        let Some(stripped) = strip_prefix_segments(&all_segs, eprefix.required) else {
            return false;
        };
        stripped
    } else if let Some(stripped) = strip_prefix_segments(&all_segs, eprefix.optional) {
        stripped
    } else {
        &all_segs
    };

    for pat in patterns {
        if segments_match_prefix(segs.iter().copied(), pat) {
            return true;
        }
    }

    let Some(&first_seg) = segs.first() else {
        return false;
    };
    let second = segs.get(1).copied();
    let Some((prefix_idx, consumed)) = OwnerAliases::prefix_index(first_seg, second) else {
        return false;
    };
    let mask = aliases.equiv[prefix_idx] & !(1u16 << prefix_idx);
    if mask == 0 {
        return false;
    }

    for (alt_idx, alt_prefix) in MERGED_USR_DIRS.iter().enumerate() {
        if (mask & (1u16 << alt_idx)) == 0 {
            continue;
        }
        for pat in patterns {
            let tail = segs.iter().copied().skip(consumed);
            if segments_match_prefix(alt_prefix.iter().copied().chain(tail), pat) {
                return true;
            }
        }
    }
    false
}

fn segments_match_prefix<'a>(
    mut path_segs: impl Iterator<Item = &'a str>,
    pat_segs: &[&str],
) -> bool {
    for &pat in pat_segs {
        let Some(seg) = path_segs.next() else {
            return false;
        };
        if !segment_glob_match(pat, seg) {
            return false;
        }
    }
    true
}

/// Linear-time wildcard matcher (`*`, `?`, `[abc]`, `[a-z]`, `[!a]`) for a
/// single path segment.
fn segment_glob_match(pattern: &str, text: &str) -> bool {
    if !pattern.contains(['*', '?', '[']) {
        return pattern == text;
    }
    let pat: Vec<char> = pattern.chars().collect();
    let txt: Vec<char> = text.chars().collect();
    let (mut pi, mut ti) = (0usize, 0usize);
    let (mut star_p, mut star_t) = (None, 0usize);

    while ti < txt.len() {
        if pi < pat.len() {
            match pat[pi] {
                '*' => {
                    star_p = Some(pi);
                    star_t = ti;
                    pi += 1;
                    continue;
                }
                '?' => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                '[' => {
                    if let Some((matched, next_pi)) = match_char_class(&pat[pi..], txt[ti]) {
                        if matched {
                            pi += next_pi;
                            ti += 1;
                            continue;
                        }
                    } else if txt[ti] == '[' {
                        pi += 1;
                        ti += 1;
                        continue;
                    }
                }
                c if c == txt[ti] => {
                    pi += 1;
                    ti += 1;
                    continue;
                }
                _ => {}
            }
        }
        if let Some(sp) = star_p {
            star_t += 1;
            ti = star_t;
            pi = sp + 1;
        } else {
            return false;
        }
    }
    while pi < pat.len() && pat[pi] == '*' {
        pi += 1;
    }
    pi == pat.len()
}

fn match_char_class(pat: &[char], ch: char) -> Option<(bool, usize)> {
    let mut i = 1;
    let negate = matches!(pat.get(i), Some('!' | '^'));
    if negate {
        i += 1;
    }
    let start = i;
    let mut matched = false;
    while i < pat.len() {
        if pat[i] == ']' && i > start {
            return Some((if negate { !matched } else { matched }, i + 1));
        }
        if i + 2 < pat.len() && pat[i + 1] == '-' && pat[i + 2] != ']' {
            if pat[i] <= ch && ch <= pat[i + 2] {
                matched = true;
            }
            i += 3;
        } else {
            if pat[i] == ch {
                matched = true;
            }
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::super::load_vdb;
    use super::super::tests::TempVdb;
    use super::*;

    #[test]
    fn vdb_packages_owning_handles_merged_usr_globs_excludes_and_spaces() {
        let tmp = TempVdb::new("owner-scan");

        // 1. Classic /lib/modules kernel module package (spaces in path too)
        tmp.write("var/db/pkg/sys-fs/zfs-2.4.4/SLOT", "0/7\n");
        tmp.write(
            "var/db/pkg/sys-fs/zfs-2.4.4/CONTENTS",
            concat!(
                "dir /usr/lib/modules-load.d\n",
                "obj /usr/lib/modules-load.d/zfs.conf 00000000000000000000000000000001 100\n",
                "dir /lib/modules\n",
                "obj /lib/modules/6.12/my extra/zfs.ko 00000000000000000000000000000002 100\n",
            ),
        );

        // 2. Merged-usr /usr/lib/modules kernel module package
        tmp.write("var/db/pkg/x11-drivers/nvidia-drivers-580.0/SLOT", "0\n");
        tmp.write(
            "var/db/pkg/x11-drivers/nvidia-drivers-580.0/CONTENTS",
            concat!(
                "dir /usr/lib/modules/6.12/video\n",
                "obj /usr/lib/modules/6.12/video/nvidia.ko 00000000000000000000000000000003 100\n",
                "dir /usr/lib64/xorg/modules/drivers\n",
                "obj /usr/lib64/xorg/modules/drivers/nvidia_drv.so 00000000000000000000000000000004 100\n",
            ),
        );

        // 3. Distribution kernel owns both /usr/lib/modules and /usr/src/linux-* -> excluded
        tmp.write(
            "var/db/pkg/sys-kernel/gentoo-kernel-6.12.0/SLOT",
            "6.12.0\n",
        );
        tmp.write(
            "var/db/pkg/sys-kernel/gentoo-kernel-6.12.0/CONTENTS",
            concat!(
                "dir /usr/lib/modules/6.12.0\n",
                "obj /usr/lib/modules/6.12.0/vmlinuz 00000000000000000000000000000005 100\n",
                "dir /usr/src/linux-6.12.0-gentoo\n",
                "obj /usr/src/linux-6.12.0-gentoo/Makefile 00000000000000000000000000000006 100\n",
            ),
        );

        // 4. Package owning /usr/lib/modules-load.d ONLY -> MUST NOT match /lib/modules!
        tmp.write("var/db/pkg/sys-apps/systemd-257/SLOT", "0\n");
        tmp.write(
            "var/db/pkg/sys-apps/systemd-257/CONTENTS",
            concat!(
                "dir /usr/lib/modules-load.d\n",
                "obj /usr/lib/modules-load.d/base.conf 00000000000000000000000000000007 100\n",
                "dir /usr/lib64/xorg/modules-extra\n",
            ),
        );

        // 5. xorg-server owns /usr/lib64/xorg/modules AND /usr/bin/Xorg -> excluded
        tmp.write("var/db/pkg/x11-base/xorg-server-21.1/SLOT", "0\n");
        tmp.write(
            "var/db/pkg/x11-base/xorg-server-21.1/CONTENTS",
            concat!(
                "obj /usr/bin/Xorg 00000000000000000000000000000008 100\n",
                "dir /usr/lib64/xorg/modules\n",
                "obj /usr/lib64/xorg/modules/libwfb.so 00000000000000000000000000000009 100\n",
            ),
        );

        // 6. Merged-usr /lib64/xorg/modules driver with symlink + Xorg.wrap (NOT /usr/bin/Xorg)
        tmp.write("var/db/pkg/x11-drivers/xf86-video-amdgpu-25.0/SLOT", "0\n");
        tmp.write(
            "var/db/pkg/x11-drivers/xf86-video-amdgpu-25.0/CONTENTS",
            concat!(
                "obj /usr/bin/Xorg.wrap 0000000000000000000000000000000a 100\n",
                "sym /lib64/xorg/modules/drivers/amdgpu_drv.so -> amdgpu_drv.so.1 100\n",
            ),
        );

        let vdb = load_vdb(&tmp.0).unwrap();

        let mod_pkgs: Vec<String> =
            vdb_packages_owning(&tmp.0, &vdb, &["/lib/modules"], &["/usr/src/linux*"])
                .into_iter()
                .map(|p| p.cpv.to_string())
                .collect();
        assert_eq!(
            mod_pkgs,
            vec!["sys-fs/zfs-2.4.4", "x11-drivers/nvidia-drivers-580.0"]
        );

        let x11_pkgs: Vec<String> = vdb_packages_owning(
            &tmp.0,
            &vdb,
            &["/usr/lib*/xorg/modules"],
            &["/usr/bin/Xorg"],
        )
        .into_iter()
        .map(|p| p.cpv.to_string())
        .collect();
        assert_eq!(
            x11_pkgs,
            vec![
                "x11-drivers/nvidia-drivers-580.0",
                "x11-drivers/xf86-video-amdgpu-25.0",
            ]
        );

        // Empty include list returns empty without error.
        assert!(vdb_packages_owning(&tmp.0, &vdb, &[], &[]).is_empty());
    }

    #[test]
    fn vdb_packages_owning_respects_true_split_usr_dirs() {
        let tmp = TempVdb::new("split-usr");
        // Create distinct non-symlink `/lib` and `/usr/lib` directories.
        fs::create_dir_all(tmp.0.join("lib")).unwrap();
        fs::create_dir_all(tmp.0.join("usr/lib")).unwrap();

        tmp.write("var/db/pkg/app-misc/in-usr-1.0/SLOT", "0\n");
        tmp.write(
            "var/db/pkg/app-misc/in-usr-1.0/CONTENTS",
            "obj /usr/lib/modules/6.12/foo.ko 00000000000000000000000000000001 100\n",
        );
        tmp.write("var/db/pkg/app-misc/in-lib-1.0/SLOT", "0\n");
        tmp.write(
            "var/db/pkg/app-misc/in-lib-1.0/CONTENTS",
            "obj /lib/modules/6.12/bar.ko 00000000000000000000000000000002 100\n",
        );

        let vdb = load_vdb(&tmp.0).unwrap();
        let hits: Vec<String> = vdb_packages_owning(&tmp.0, &vdb, &["/lib/modules"], &[])
            .into_iter()
            .map(|p| p.cpv.to_string())
            .collect();
        assert_eq!(hits, vec!["app-misc/in-lib-1.0"]);
    }

    #[test]
    fn vdb_packages_owning_parallel_scan_preserves_deterministic_order() {
        let tmp = TempVdb::new("parallel-owners");
        let mut expected = Vec::new();
        for i in 0..40u32 {
            let pf = format!("pkg{i:02}-1.0");
            tmp.write(&format!("var/db/pkg/app-misc/{pf}/SLOT"), "0\n");
            if i % 5 == 0 {
                tmp.write(
                    &format!("var/db/pkg/app-misc/{pf}/CONTENTS"),
                    "obj /usr/lib/modules/6.12/mod.ko 00000000000000000000000000000001 100\n",
                );
                expected.push(format!("app-misc/{pf}"));
            } else {
                tmp.write(
                    &format!("var/db/pkg/app-misc/{pf}/CONTENTS"),
                    "obj /usr/bin/tool 00000000000000000000000000000002 100\n",
                );
            }
        }

        let vdb = load_vdb(&tmp.0).unwrap();
        assert_eq!(vdb.len(), 40);
        let hits: Vec<String> =
            vdb_packages_owning(&tmp.0, &vdb, &["/lib/modules"], &["/usr/src/linux*"])
                .into_iter()
                .map(|p| p.cpv.to_string())
                .collect();
        assert_eq!(hits, expected);
    }
}
