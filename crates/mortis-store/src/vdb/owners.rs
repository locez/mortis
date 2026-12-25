//! Lazy VDB `CONTENTS` file-owner scanner mirroring Portage `OwnerSet`
//! (`@module-rebuild`, `@x11-module-rebuild`) with merged-usr symlink aliasing.

use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

use crate::config::join_under;

use super::{VdbIndex, VdbPkg};

/// Canonical top-level system directories checked for merged-usr / merged-sbin
/// symlink equivalence when matching `OwnerSet` globs against VDB `CONTENTS`.
const MERGED_USR_DIRS: [&[&str]; 10] = [
    &["lib"],
    &["usr", "lib"],
    &["lib64"],
    &["usr", "lib64"],
    &["lib32"],
    &["usr", "lib32"],
    &["bin"],
    &["usr", "bin"],
    &["sbin"],
    &["usr", "sbin"],
];

const MERGED_USR_DEFAULT_PAIRS: [(usize, usize); 5] = [
    (0, 1), // /lib <-> /usr/lib
    (2, 3), // /lib64 <-> /usr/lib64
    (4, 5), // /lib32 <-> /usr/lib32
    (6, 7), // /bin <-> /usr/bin
    (8, 9), // /sbin <-> /usr/sbin
];

/// Precomputed bitmask of equivalent top-level system directories under `root`.
/// Bit `j` in `equiv[i]` is set iff `MERGED_USR_DIRS[j]` aliases `MERGED_USR_DIRS[i]`.
struct OwnerAliases {
    equiv: [u16; 10],
}

impl OwnerAliases {
    fn detect(root: &Path) -> Self {
        let mut equiv = [0u16; 10];
        let mut ids: [Option<(u64, u64)>; 10] = [None; 10];
        let mut real_dir: [bool; 10] = [false; 10];

        for (i, segs) in MERGED_USR_DIRS.iter().enumerate() {
            equiv[i] = 1 << i;
            let mut p = root.to_path_buf();
            for seg in *segs {
                p.push(seg);
            }
            if let Ok(lst) = fs::symlink_metadata(&p) {
                real_dir[i] = !lst.file_type().is_symlink() && lst.is_dir();
            }
            if let Ok(st) = fs::metadata(&p) {
                ids[i] = Some((st.dev(), st.ino()));
            }
        }

        // Group any directories resolving to the exact same `(dev, ino)` on disk
        // (covers `/lib -> /usr/lib`, `/sbin -> /usr/bin`, `/usr/sbin -> bin`, etc.).
        for i in 0..MERGED_USR_DIRS.len() {
            let Some(id_i) = ids[i] else { continue };
            for j in (i + 1)..MERGED_USR_DIRS.len() {
                if ids[j] == Some(id_i) {
                    equiv[i] |= 1 << j;
                    equiv[j] |= 1 << i;
                }
            }
        }

        // For synthetic test roots or merged-usr systems where at least one side
        // is absent or a symlink (i.e. NOT a true split-usr pair of two distinct
        // non-symlink directories), pair each standard merged-usr directory pair.
        for (a, b) in MERGED_USR_DEFAULT_PAIRS {
            if !(real_dir[a] && real_dir[b] && ids[a] != ids[b]) {
                equiv[a] |= 1 << b;
                equiv[b] |= 1 << a;
            }
        }

        Self { equiv }
    }

    fn prefix_index(first: &str, second: Option<&str>) -> Option<(usize, usize)> {
        match (first, second) {
            ("usr", Some("lib")) => Some((1, 2)),
            ("usr", Some("lib64")) => Some((3, 2)),
            ("usr", Some("lib32")) => Some((5, 2)),
            ("usr", Some("bin")) => Some((7, 2)),
            ("usr", Some("sbin")) => Some((9, 2)),
            ("lib", _) => Some((0, 1)),
            ("lib64", _) => Some((2, 1)),
            ("lib32", _) => Some((4, 1)),
            ("bin", _) => Some((6, 1)),
            ("sbin", _) => Some((8, 1)),
            _ => None,
        }
    }
}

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

    let vdb_root = join_under(root, "var/db/pkg");
    let aliases = OwnerAliases::detect(root);

    if vdb.packages.len() <= 32 {
        return vdb
            .packages
            .iter()
            .filter(|p| pkg_matches_owner_rules(&vdb_root, p, &includes, &excludes, &aliases))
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
            .filter(|p| pkg_matches_owner_rules(&vdb_root, p, &includes, &excludes, &aliases))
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
                s.spawn(move || {
                    chunk
                        .iter()
                        .filter(|p| {
                            pkg_matches_owner_rules(vdb_root, p, includes, excludes, aliases)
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

fn pkg_matches_owner_rules(
    vdb_root: &Path,
    pkg: &VdbPkg,
    includes: &[Vec<&str>],
    excludes: &[Vec<&str>],
    aliases: &OwnerAliases,
) -> bool {
    let contents_path = vdb_root
        .join(&pkg.cpv.category)
        .join(pkg.cpv.pf())
        .join("CONTENTS");
    let Ok(bytes) = fs::read(&contents_path) else {
        return false;
    };
    let text = String::from_utf8_lossy(&bytes);
    contents_matches_owner_rules(&text, includes, excludes, aliases)
}

fn contents_matches_owner_rules(
    text: &str,
    includes: &[Vec<&str>],
    excludes: &[Vec<&str>],
    aliases: &OwnerAliases,
) -> bool {
    let mut included = false;
    for raw_line in text.lines() {
        let Some(path) = parse_contents_path(raw_line) else {
            continue;
        };
        if !excludes.is_empty() && path_matches_any(path, excludes, aliases) {
            return false;
        }
        if !included && path_matches_any(path, includes, aliases) {
            if excludes.is_empty() {
                return true;
            }
            included = true;
        }
    }
    included
}

fn parse_contents_path(raw_line: &str) -> Option<&str> {
    let line = raw_line.trim_end_matches('\r');
    if let Some(rest) = line
        .strip_prefix("dir ")
        .or_else(|| line.strip_prefix("fif "))
        .or_else(|| line.strip_prefix("dev "))
    {
        return (!rest.is_empty()).then_some(rest);
    }
    if let Some(rest) = line.strip_prefix("obj ") {
        let (before_mtime, _mtime) = rest.rsplit_once(' ')?;
        let (path, _md5) = before_mtime.rsplit_once(' ')?;
        return (!path.is_empty()).then_some(path);
    }
    if let Some(rest) = line.strip_prefix("sym ") {
        let (before_mtime, _mtime) = rest.rsplit_once(' ')?;
        let (path, _target) = before_mtime.rsplit_once(" -> ")?;
        return (!path.is_empty()).then_some(path);
    }
    None
}

fn split_path_segments(path: &str) -> Vec<&str> {
    path.trim().split('/').filter(|s| !s.is_empty()).collect()
}

fn path_matches_any(path: &str, patterns: &[Vec<&str>], aliases: &OwnerAliases) -> bool {
    let mut segs = path.split('/').filter(|s| !s.is_empty());
    let first = segs.next();
    let second = segs.next();

    for pat in patterns {
        if segments_match_prefix(path.split('/').filter(|s| !s.is_empty()), pat) {
            return true;
        }
    }

    let Some(first_seg) = first else {
        return false;
    };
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
            let tail = path.split('/').filter(|s| !s.is_empty()).skip(consumed);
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
