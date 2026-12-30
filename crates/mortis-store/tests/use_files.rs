//! Integration tests for `use_desc` (Portage USE flag descriptions) and
//! `contents` (VDB `CONTENTS` file-list parser & reverse-owner engine).

mod common;

use std::fs;
use std::os::unix::fs::symlink;

use common::TempRoot;
use mortis_pms::{Cpn, Cpv};
use mortis_store::config::{PortageConfig, RepoConfig};
use mortis_store::contents::{
    ContentsEntry, ContentsKind, FileOwnerMatch, find_file_owners, parse_contents_line,
    read_vdb_contents,
};
use mortis_store::use_desc::{UseDescIndex, UseFlagLookup};

const SAMPLE_MD5: &str = "0123456789abcdef0123456789abcdef";

fn make_repo(name: &str, location: std::path::PathBuf, priority: i32) -> RepoConfig {
    RepoConfig {
        name: name.to_owned(),
        location,
        priority,
        ..RepoConfig::default()
    }
}

fn cpn(s: &str) -> Cpn {
    s.parse().unwrap()
}

fn cpv(s: &str) -> Cpv {
    s.parse().unwrap()
}

#[test]
fn use_desc_loads_global_local_expand_repo_priority_and_user_overrides() {
    let tmp = TempRoot::new("use-desc");
    let gentoo = tmp.0.join("repos/gentoo");
    let low_overlay = tmp.0.join("repos/low-overlay");
    let high_overlay = tmp.0.join("repos/high-overlay");

    tmp.write(
        "repos/gentoo/profiles/use.desc",
        concat!(
            "# Global USE flags\n",
            "\n",
            "ssl - Add support for SSL/TLS - Secure Socket Layer\n",
            "gnutls - Enable TLS and SSL support via net-libs/gnutls\n",
            "wayland - Enable dev-libs/wayland backend\n",
            "video_cards_amdgpu - Fallback global amdgpu description\n",
            "malformed line without separator\n",
        ),
    );
    tmp.write(
        "repos/gentoo/profiles/use.local.desc",
        concat!(
            "# Package-local flags\n",
            "dev-libs/openssl:asm - Hand-written assembly crypto\n",
            "media-libs/mesa:video_cards_amdgpu - Mesa RADV/RadeonSI support\n",
            "media-libs/mesa:wayland - Mesa Wayland EGL platform\n",
            "net-misc/curl:ssl - Curl TLS backend (gentoo)\n",
            "bad-cpn:foo - Ignored invalid CPN\n",
        ),
    );
    tmp.write(
        "repos/gentoo/profiles/desc/video_cards.desc",
        concat!(
            "# VIDEO_CARDS\n",
            "amdgpu - VIDEO_CARDS setting to build driver for amdgpu video cards\n",
            "intel - VIDEO_CARDS setting to build driver for intel video cards\n",
        ),
    );
    tmp.write(
        "repos/gentoo/profiles/desc/python_targets.desc",
        "python3_12 - Build with Python 3.12\n",
    );
    tmp.write(
        "repos/gentoo/profiles/desc/cpu_flags_x86.desc",
        "avx2 - Adds support for Advanced Vector Extensions 2\n",
    );
    tmp.write(
        "repos/gentoo/profiles/desc/l10n.desc",
        "zh-CN - Chinese (China)\n",
    );

    // Lower-priority overlay overrides gentoo's `ssl` local desc & adds `custom`.
    tmp.write(
        "repos/low-overlay/profiles/use.desc",
        "custom - From low overlay\n",
    );
    tmp.write(
        "repos/low-overlay/profiles/use.local.desc",
        "net-misc/curl:ssl - Curl TLS backend (low overlay)\n",
    );

    // Higher-priority overlay overrides low overlay and adds a second local `ssl` owner.
    tmp.write(
        "repos/high-overlay/profiles/use.desc",
        "custom - From high overlay\n",
    );
    tmp.write(
        "repos/high-overlay/profiles/use.local.desc",
        concat!(
            "app-misc/demo:ssl - Demo package SSL support\n",
            "net-misc/curl:ssl - Curl TLS backend (high overlay)\n",
        ),
    );
    tmp.write(
        "repos/high-overlay/profiles/desc/video_cards.desc",
        "intel - High overlay Intel driver description\n",
    );

    // /etc/portage/profile overrides all repositories.
    tmp.write(
        "etc/portage/profile/use.desc",
        "wayland - User profile override for Wayland\n",
    );
    tmp.write(
        "etc/portage/profile/desc/python_targets.desc",
        "python3_12 - User override for Python 3.12\n",
    );

    // Deliberately pass repos out of priority order to verify sorting!
    let config = PortageConfig {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        main_repo: "gentoo".to_owned(),
        repos: vec![
            make_repo("high-overlay", high_overlay, 50),
            make_repo("gentoo", gentoo, -1000),
            make_repo("low-overlay", low_overlay, 10),
            // Missing repo directory should be tolerated cleanly.
            make_repo("missing-repo", tmp.0.join("repos/does-not-exist"), 100),
        ],
        ..PortageConfig::default()
    };

    let idx = UseDescIndex::load(&config);

    // Priority override checks (highest overlay and /etc/portage/profile win).
    assert_eq!(idx.describe_global("custom"), Some("From high overlay"));
    assert_eq!(
        idx.describe_global("wayland"),
        Some("User profile override for Wayland")
    );
    // Split on FIRST `" - "` preserves embedded `" - "` in descriptions.
    assert_eq!(
        idx.describe_global("ssl"),
        Some("Add support for SSL/TLS - Secure Socket Layer")
    );

    // Precedence of `describe()`: local > expand > global.
    let mesa = cpn("media-libs/mesa");
    let curl = cpn("net-misc/curl");
    let other = cpn("sys-apps/coreutils");

    assert_eq!(
        idx.describe(Some(&mesa), "video_cards_amdgpu"),
        Some("Mesa RADV/RadeonSI support")
    );
    assert_eq!(
        idx.describe(Some(&other), "video_cards_amdgpu"),
        Some("VIDEO_CARDS setting to build driver for amdgpu video cards")
    );
    assert_eq!(
        idx.describe(None, "video_cards_amdgpu"),
        Some("VIDEO_CARDS setting to build driver for amdgpu video cards")
    );
    assert_eq!(
        idx.describe_global("video_cards_amdgpu"),
        Some("Fallback global amdgpu description")
    );
    assert_eq!(
        idx.describe(Some(&curl), "ssl"),
        Some("Curl TLS backend (high overlay)")
    );
    assert_eq!(
        idx.describe(Some(&other), "ssl"),
        Some("Add support for SSL/TLS - Secure Socket Layer")
    );
    assert_eq!(
        idx.describe_local(&cpn("dev-libs/openssl"), "asm"),
        Some("Hand-written assembly crypto")
    );
    assert_eq!(idx.describe(None, "nonexistent"), None);

    // USE_EXPAND flag naming & override checks.
    assert_eq!(
        idx.describe(None, "python_targets_python3_12"),
        Some("User override for Python 3.12")
    );
    assert_eq!(
        idx.describe(None, "cpu_flags_x86_avx2"),
        Some("Adds support for Advanced Vector Extensions 2")
    );
    assert_eq!(idx.describe(None, "l10n_zh-CN"), Some("Chinese (China)"));
    assert_eq!(
        idx.describe(None, "video_cards_intel"),
        Some("High overlay Intel driver description")
    );

    // `lookup()` returns global, expand, and CPN-sorted local descriptions.
    assert_eq!(
        idx.lookup("ssl"),
        UseFlagLookup {
            flag: "ssl".to_owned(),
            global: Some("Add support for SSL/TLS - Secure Socket Layer".to_owned()),
            expand: None,
            local: vec![
                (cpn("app-misc/demo"), "Demo package SSL support".to_owned()),
                (
                    cpn("net-misc/curl"),
                    "Curl TLS backend (high overlay)".to_owned()
                ),
            ],
        }
    );
    assert_eq!(
        idx.lookup("video_cards_amdgpu"),
        UseFlagLookup {
            flag: "video_cards_amdgpu".to_owned(),
            global: Some("Fallback global amdgpu description".to_owned()),
            expand: Some((
                "VIDEO_CARDS".to_owned(),
                "VIDEO_CARDS setting to build driver for amdgpu video cards".to_owned(),
            )),
            local: vec![(
                cpn("media-libs/mesa"),
                "Mesa RADV/RadeonSI support".to_owned()
            )],
        }
    );

    // Case-insensitive search helper ranks flag-name matches ahead of desc-only matches.
    let ssl_hits = idx.search_descriptions("SSL");
    assert_eq!(
        ssl_hits,
        vec![
            (
                "ssl".to_owned(),
                "Add support for SSL/TLS - Secure Socket Layer".to_owned(),
            ),
            (
                "gnutls".to_owned(),
                "Enable TLS and SSL support via net-libs/gnutls".to_owned(),
            ),
        ]
    );
    let hits = idx.search_descriptions("AMDGPU");
    assert_eq!(
        hits,
        vec![(
            "video_cards_amdgpu".to_owned(),
            "VIDEO_CARDS setting to build driver for amdgpu video cards".to_owned(),
        )]
    );
    let avx_hits = idx.search_descriptions("vector extensions");
    assert_eq!(
        avx_hits,
        vec![(
            "cpu_flags_x86_avx2".to_owned(),
            "Adds support for Advanced Vector Extensions 2".to_owned(),
        )]
    );
    assert!(idx.search_descriptions("   ").is_empty());
}

#[test]
fn parse_contents_line_handles_all_formats_spaces_and_malformed_lines() {
    assert_eq!(
        parse_contents_line("dir /usr/share/My App Docs"),
        Some(ContentsEntry {
            kind: ContentsKind::Dir,
            path: "/usr/share/My App Docs".to_owned(),
            md5: None,
            target: None,
            mtime: None,
        })
    );

    assert_eq!(
        parse_contents_line(&format!(
            "obj /usr/share/My App/hello world.txt {} 1700000123\r",
            SAMPLE_MD5.to_ascii_uppercase()
        )),
        Some(ContentsEntry {
            kind: ContentsKind::Obj,
            path: "/usr/share/My App/hello world.txt".to_owned(),
            md5: Some(SAMPLE_MD5.to_owned()),
            target: None,
            mtime: Some(1_700_000_123),
        })
    );

    assert_eq!(
        parse_contents_line("sym /usr/share/My Link/app -> ../Target Dir/real binary 1700000456"),
        Some(ContentsEntry {
            kind: ContentsKind::Sym,
            path: "/usr/share/My Link/app".to_owned(),
            md5: None,
            target: Some("../Target Dir/real binary".to_owned()),
            mtime: Some(1_700_000_456),
        })
    );

    // Invalid / blank / malformed lines return None.
    for bad in [
        "",
        "dir ",
        "obj /usr/bin/foo not-a-32-char-md5 100",
        &format!("obj /usr/bin/foo {SAMPLE_MD5} notanumber"),
        "sym /bin/sh missing-arrow 100",
        "sym  -> /bin/bash 100",
        "sym /bin/sh ->  100",
        "unknown /usr/bin/foo",
        "dir /bad\0path",
    ] {
        assert_eq!(parse_contents_line(bad), None, "expected None for {bad:?}");
    }
}

#[test]
fn read_vdb_contents_reads_entries_and_returns_empty_when_missing() {
    let tmp = TempRoot::new("vdb-contents");
    tmp.write(
        "var/db/pkg/sys-apps/ripgrep-14.1.1/CONTENTS",
        &format!(
            concat!(
                "dir /usr/bin\n",
                "obj /usr/bin/rg {md5} 1700000001\n",
                "sym /usr/share/man/man1/rg.1 -> rg-14.1.gz 1700000002\n",
            ),
            md5 = SAMPLE_MD5
        ),
    );

    let entries = read_vdb_contents(&tmp.0, &cpv("sys-apps/ripgrep-14.1.1")).unwrap();
    assert_eq!(entries.len(), 3);
    assert_eq!(entries[0].kind, ContentsKind::Dir);
    assert_eq!(entries[0].path, "/usr/bin");
    assert_eq!(entries[1].kind, ContentsKind::Obj);
    assert_eq!(entries[1].path, "/usr/bin/rg");
    assert_eq!(entries[1].md5.as_deref(), Some(SAMPLE_MD5));
    assert_eq!(entries[1].mtime, Some(1_700_000_001));
    assert_eq!(entries[2].kind, ContentsKind::Sym);
    assert_eq!(entries[2].target.as_deref(), Some("rg-14.1.gz"));

    // Missing CONTENTS returns empty Vec cleanly.
    let missing = read_vdb_contents(&tmp.0, &cpv("sys-apps/absent-1.0")).unwrap();
    assert!(missing.is_empty());
}

#[test]
fn find_file_owners_handles_merged_usr_basenames_symlinks_normalization_and_merging_skip() {
    let tmp = TempRoot::new("file-owners");

    // Set up merged-usr symlinks + executable symlink on disk under `tmp`.
    fs::create_dir_all(tmp.0.join("usr/bin")).unwrap();
    fs::create_dir_all(tmp.0.join("usr/lib64")).unwrap();
    symlink("usr/bin", tmp.0.join("bin")).unwrap();
    symlink("usr/lib64", tmp.0.join("lib64")).unwrap();
    tmp.write("usr/bin/bash", "#!/bin/sh\n");
    symlink("bash", tmp.0.join("usr/bin/sh")).unwrap();
    // Absolute symlink inside custom root pointing to `/usr/bin/rg`.
    tmp.write("usr/bin/rg", "binary");
    symlink("/usr/bin/rg", tmp.0.join("usr/bin/rg-alias")).unwrap();

    // Populate >4 categories to exercise parallel `std::thread::scope` scanning.
    tmp.write(
        "var/db/pkg/sys-apps/ripgrep-14.1.1/CONTENTS",
        &format!("dir /usr/bin\nobj /usr/bin/rg {SAMPLE_MD5} 100\n"),
    );
    tmp.write(
        "var/db/pkg/app-shells/bash-5.2/CONTENTS",
        &format!(
            "obj /usr/bin/bash {SAMPLE_MD5} 101\nobj /usr/share/doc/bash/my guide.txt {SAMPLE_MD5} 102\n"
        ),
    );
    tmp.write(
        "var/db/pkg/app-alternatives/sh-0/CONTENTS",
        "sym /bin/sh -> bash 103\n",
    );
    tmp.write(
        "var/db/pkg/sys-libs/zlib-1.3.1/CONTENTS",
        &format!(
            "obj /usr/lib64/libz.so.1.3.1 {SAMPLE_MD5} 104\nsym /usr/lib64/libz.so.1 -> libz.so.1.3.1 105\n"
        ),
    );
    tmp.write(
        "var/db/pkg/dev-util/helper-1.0/CONTENTS",
        &format!("obj /usr/libexec/rg {SAMPLE_MD5} 106\n"),
    );
    // `-MERGING-*` directory MUST be ignored!
    tmp.write(
        "var/db/pkg/sys-apps/-MERGING-ripgrep-15.0.0/CONTENTS",
        &format!("obj /usr/bin/rg {SAMPLE_MD5} 999\n"),
    );

    let prefixed_root_query = tmp
        .0
        .join("usr/bin/../bin/rg")
        .to_string_lossy()
        .into_owned();
    let queries = vec![
        "/bin/rg".to_owned(),           // merged-usr /bin -> /usr/bin
        "/lib64/libz.so.1".to_owned(),  // merged-usr /lib64 -> /usr/lib64
        "/bin/sh".to_owned(),           // symlink /bin/sh -> /usr/bin/bash + owner of /bin/sh
        "/usr/bin/rg-alias".to_owned(), // absolute symlink inside root -> /usr/bin/rg
        "./usr/share/doc/bash/../bash/my guide.txt/".to_owned(), // relative + `..` + space + trailing `/`
        prefixed_root_query,                                     // path prefixed with custom `root`
        "rg".to_owned(),              // bare basename across multiple packages
        "libz.so.1".to_owned(),       // bare library basename
        "/does/not/exist".to_owned(), // unmatched query
    ];

    let results = find_file_owners(&tmp.0, &queries).unwrap();
    assert_eq!(results.len(), queries.len());

    let pairs = |hits: &[FileOwnerMatch]| -> Vec<(String, String)> {
        hits.iter()
            .map(|m| (m.cpv.to_string(), m.entry.path.clone()))
            .collect()
    };

    // 0: /bin/rg -> sys-apps/ripgrep-14.1.1 (NOT -MERGING-ripgrep-15.0.0)
    assert_eq!(
        pairs(&results[0].1),
        vec![(
            "sys-apps/ripgrep-14.1.1".to_owned(),
            "/usr/bin/rg".to_owned()
        )]
    );

    // 1: /lib64/libz.so.1 -> sys-libs/zlib-1.3.1
    assert_eq!(
        pairs(&results[1].1),
        vec![(
            "sys-libs/zlib-1.3.1".to_owned(),
            "/usr/lib64/libz.so.1".to_owned()
        )]
    );

    // 2: /bin/sh -> both app-alternatives/sh-0 (`/bin/sh` sym) and app-shells/bash-5.2 (`/usr/bin/bash`), sorted by (cpv, path)
    assert_eq!(
        pairs(&results[2].1),
        vec![
            ("app-alternatives/sh-0".to_owned(), "/bin/sh".to_owned()),
            ("app-shells/bash-5.2".to_owned(), "/usr/bin/bash".to_owned()),
        ]
    );

    // 3: /usr/bin/rg-alias -> resolves inside root to /usr/bin/rg
    assert_eq!(
        pairs(&results[3].1),
        vec![(
            "sys-apps/ripgrep-14.1.1".to_owned(),
            "/usr/bin/rg".to_owned()
        )]
    );

    // 4: normalized relative path with `..`, space, and trailing `/`
    assert_eq!(
        pairs(&results[4].1),
        vec![(
            "app-shells/bash-5.2".to_owned(),
            "/usr/share/doc/bash/my guide.txt".to_owned()
        )]
    );

    // 5: root-prefixed absolute path
    assert_eq!(
        pairs(&results[5].1),
        vec![(
            "sys-apps/ripgrep-14.1.1".to_owned(),
            "/usr/bin/rg".to_owned()
        )]
    );

    // 6: bare basename `rg` matches both dev-util/helper and sys-apps/ripgrep, sorted by CPV
    assert_eq!(
        pairs(&results[6].1),
        vec![
            (
                "dev-util/helper-1.0".to_owned(),
                "/usr/libexec/rg".to_owned()
            ),
            (
                "sys-apps/ripgrep-14.1.1".to_owned(),
                "/usr/bin/rg".to_owned()
            ),
        ]
    );

    // 7: bare basename `libz.so.1`
    assert_eq!(
        pairs(&results[7].1),
        vec![(
            "sys-libs/zlib-1.3.1".to_owned(),
            "/usr/lib64/libz.so.1".to_owned()
        )]
    );

    // 8: unmatched returns empty Vec
    assert!(results[8].1.is_empty());
}

#[test]
fn find_file_owners_respects_true_split_usr_and_missing_vdb() {
    // Missing VDB root returns empty matches for each query cleanly.
    let empty = TempRoot::new("owners-empty");
    let res = find_file_owners(&empty.0, &["/usr/bin/foo".to_owned()]).unwrap();
    assert_eq!(res, vec![("/usr/bin/foo".to_owned(), Vec::new())]);
    assert!(find_file_owners(&empty.0, &[]).unwrap().is_empty());

    // True split-usr: distinct non-symlink `/bin` and `/usr/bin` do NOT alias each other.
    let split = TempRoot::new("owners-split-usr");
    fs::create_dir_all(split.0.join("bin")).unwrap();
    fs::create_dir_all(split.0.join("usr/bin")).unwrap();
    fs::create_dir_all(split.0.join("opt")).unwrap();
    // Dangling absolute symlink whose target directory doesn't exist on disk (only in VDB),
    // plus a cyclic symlink pair (`loop-a` <-> `loop-b`) to verify loop termination.
    symlink("/usr/local/app", split.0.join("opt/link")).unwrap();
    symlink("loop-b", split.0.join("opt/loop-a")).unwrap();
    symlink("loop-a", split.0.join("opt/loop-b")).unwrap();
    split.write(
        "var/db/pkg/app-misc/in-usr-1.0/CONTENTS",
        &format!("obj /usr/bin/tool {SAMPLE_MD5} 100\n"),
    );
    split.write(
        "var/db/pkg/app-misc/in-bin-1.0/CONTENTS",
        &format!(
            "obj /bin/tool {SAMPLE_MD5} 100\nobj /usr/local/app/sub/runner {SAMPLE_MD5} 101\nsym /opt/loop-a -> loop-b 102\n"
        ),
    );

    let hits = find_file_owners(
        &split.0,
        &[
            "/bin/tool".to_owned(),
            "/usr/bin/tool".to_owned(),
            "/opt/link/sub/runner".to_owned(),
            "/opt/loop-a".to_owned(),
        ],
    )
    .unwrap();
    assert_eq!(hits[0].1.len(), 1);
    assert_eq!(hits[0].1[0].cpv.to_string(), "app-misc/in-bin-1.0");
    assert_eq!(hits[1].1.len(), 1);
    assert_eq!(hits[1].1[0].cpv.to_string(), "app-misc/in-usr-1.0");
    assert_eq!(hits[2].1.len(), 1);
    assert_eq!(hits[2].1[0].entry.path, "/usr/local/app/sub/runner");
    assert_eq!(hits[3].1.len(), 1);
    assert_eq!(hits[3].1[0].entry.path, "/opt/loop-a");

    // Cross-root merged-sbin with absolute symlink (`<root>/sbin -> /usr/bin`) stays
    // confined inside `<root>` rather than stat'ing host `/usr/bin`.
    let merged = TempRoot::new("owners-cross-root-merged-sbin");
    fs::create_dir_all(merged.0.join("usr/bin")).unwrap();
    symlink("/usr/bin", merged.0.join("bin")).unwrap();
    symlink("/usr/bin", merged.0.join("sbin")).unwrap();
    symlink("/usr/bin", merged.0.join("usr/sbin")).unwrap();
    merged.write(
        "var/db/pkg/sys-apps/merged-1.0/CONTENTS",
        &format!(
            "obj /usr/bin/ip {SAMPLE_MD5} 100\n\
             obj /sbin/ip-legacy {SAMPLE_MD5} 101\n\
             obj /usr/sbin/ip-usrsbin {SAMPLE_MD5} 102\n"
        ),
    );
    let mhits = find_file_owners(
        &merged.0,
        &[
            "/sbin/ip".to_owned(),
            "/usr/sbin/ip".to_owned(),
            // Reverse queries on non-symlink `/usr/bin/*` rely strictly on
            // `OwnerAliases::detect` grouping `<root>/sbin` and `<root>/usr/sbin`
            // with `<root>/usr/bin` by confined in-root inode.
            "/usr/bin/ip-legacy".to_owned(),
            "/usr/bin/ip-usrsbin".to_owned(),
        ],
    )
    .unwrap();
    for (i, expected_path) in [
        "/usr/bin/ip",
        "/usr/bin/ip",
        "/sbin/ip-legacy",
        "/usr/sbin/ip-usrsbin",
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(
            mhits[i].1.len(),
            1,
            "query {}: {:?}",
            mhits[i].0,
            mhits[i].1
        );
        assert_eq!(mhits[i].1[0].cpv.to_string(), "sys-apps/merged-1.0");
        assert_eq!(mhits[i].1[0].entry.path, expected_path);
    }

    // Escaping symlink (`<root>/sbin -> <outside_host_dir>` pointing to a real host
    // directory) MUST NOT resolve to or be grouped by the outside host inode.
    let outside = TempRoot::new("owners-outside-host-dir");
    fs::write(outside.0.join("host-only"), b"host").unwrap();
    let escaped = TempRoot::new("owners-cross-root-escape");
    fs::create_dir_all(escaped.0.join("usr/bin")).unwrap();
    fs::create_dir_all(escaped.0.join("usr/sbin")).unwrap();
    symlink(&outside.0, escaped.0.join("sbin")).unwrap();
    symlink(&outside.0, escaped.0.join("bin")).unwrap();
    escaped.write(
        "var/db/pkg/sys-apps/escaped-1.0/CONTENTS",
        &format!(
            "obj /sbin/host-only {SAMPLE_MD5} 100\n\
             obj /bin/bin-only {SAMPLE_MD5} 101\n"
        ),
    );
    let ehits = find_file_owners(
        &escaped.0,
        &[
            "/bin/host-only".to_owned(),
            "/sbin/bin-only".to_owned(),
            "/usr/bin/host-only".to_owned(),
        ],
    )
    .unwrap();
    assert!(
        ehits[0].1.is_empty(),
        "escaping <root>/sbin and <root>/bin symlinks must not group via host inode: {:?}",
        ehits[0].1
    );
    assert!(
        ehits[1].1.is_empty(),
        "escaping <root>/bin and <root>/sbin symlinks must not group via host inode: {:?}",
        ehits[1].1
    );
    assert!(
        ehits[2].1.is_empty(),
        "/usr/bin must not alias escaping <root>/sbin: {:?}",
        ehits[2].1
    );
}
