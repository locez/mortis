//! Regression tests for Wave 1 `mortis-store` security and Portage parity fixes:
//! - SEC-1: repo-name PMS validation, alias-gated rename, no overwrite/hijack
//! - SEC-9: bounded `O_NONBLOCK` regular-file reads (FIFO / sparse OOM) & `_eclasses_` traversal
//! - SEC-10: outer `.gpkg.tar` header/entry caps, PAX-over-GNU precedence, NUL/control bytes
//! - PAR-1: `slotmove` subslot preservation parity (`0/0 -> 1`, `0/1 -> 1`, `0/foo -> 1/foo`)
//! - PAR-15: `_*`-only USE wildcard expansion

mod common;

use std::ffi::CString;
use std::fs::{self, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::symlink;
use std::path::Path;

use common::TempRoot;
use mortis_pms::{Cpv, Slot, parse_iuse, parse_keywords};
use mortis_store::StoreError;
use mortis_store::cache::load_repos;
use mortis_store::config::{LoadOptions, PortageConfig, RepoUpdates, load_sync_repos};
use mortis_store::contents::{find_file_owners, read_vdb_contents};
use mortis_store::digest::HashAlgo;
use mortis_store::gpkg::{gpkg_has_signature, verify_gpkg};
use mortis_store::signature::SignatureVerifier;
use mortis_store::use_eval::{PkgMeta, UseEvaluator};
use mortis_store::vdb::{load_vdb, read_vdb_consolidated_seed, vdb_packages_owning};

fn load_cfg(tmp: &TempRoot) -> PortageConfig {
    PortageConfig::load(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap()
}

#[allow(unsafe_code)]
fn make_fifo(path: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let cpath = CString::new(path.as_os_str().as_bytes()).unwrap();
    // SAFETY: `cpath` is a valid NUL-terminated path pointer.
    let rc = unsafe { libc::mkfifo(cpath.as_ptr(), 0o600) };
    assert_eq!(rc, 0, "mkfifo({}) failed", path.display());
}

fn make_sparse_file(path: &Path, size_bytes: u64) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    let f = File::create(path).unwrap();
    f.set_len(size_bytes).unwrap();
}

// ============================================================================
// SEC-1: repo-name PMS validation, alias-gated rename, and hijack protection
// ============================================================================

#[test]
fn sec1_overlay_cannot_hijack_gentoo_via_layout_or_repo_name_or_aliases() {
    let tmp = TempRoot::new("sec1-hijack");
    let gentoo = tmp.0.join("repos/gentoo");
    let zzz_layout = tmp.0.join("repos/zzz-layout");
    let zzz_reponame = tmp.0.join("repos/zzz-reponame");
    let aaa_aliased = tmp.0.join("repos/aaa-aliased");
    let zzz_aliased = tmp.0.join("repos/zzz-aliased");
    let aaa_shadow = tmp.0.join("repos/aaa-shadow");

    tmp.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");

    // 1. Lexicographically later overlay claiming `repo-name = gentoo` in layout.conf (no alias)
    tmp.write(
        "repos/zzz-layout/metadata/layout.conf",
        "masters =\nrepo-name = gentoo\n",
    );
    // 2. Lexicographically later overlay claiming `gentoo` in profiles/repo_name (no alias)
    tmp.write("repos/zzz-reponame/profiles/repo_name", "gentoo\n");
    // 3. Lexicographically EARLIER overlay claiming `repo-name = gentoo` WITH `aliases = aaa-aliased`
    tmp.write(
        "repos/aaa-aliased/metadata/layout.conf",
        "masters =\nrepo-name = gentoo\naliases = aaa-aliased\n",
    );
    // 4. Lexicographically LATER overlay claiming `repo-name = gentoo` WITH `aliases = zzz-aliased`
    tmp.write(
        "repos/zzz-aliased/metadata/layout.conf",
        "masters =\nrepo-name = gentoo\naliases = zzz-aliased\n",
    );
    // 5. Lexicographically EARLIER overlay keeping its own name but declaring `aliases = gentoo`
    tmp.write(
        "repos/aaa-shadow/metadata/layout.conf",
        "masters =\nrepo-name = aaa-shadow\naliases = gentoo ok-alias\n",
    );

    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            concat!(
                "[DEFAULT]\nmain-repo = gentoo\n",
                "[aaa-aliased]\nlocation = {}\n",
                "[aaa-shadow]\nlocation = {}\npriority = -2000\n",
                "[gentoo]\nlocation = {}\n",
                "[zzz-aliased]\nlocation = {}\n",
                "[zzz-layout]\nlocation = {}\n",
                "[zzz-reponame]\nlocation = {}\n",
            ),
            aaa_aliased.display(),
            aaa_shadow.display(),
            gentoo.display(),
            zzz_aliased.display(),
            zzz_layout.display(),
            zzz_reponame.display(),
        ),
    );

    let cfg = load_cfg(&tmp);
    assert_eq!(cfg.main_repo, "gentoo");
    let g = cfg.repo("gentoo").expect("trusted gentoo repo must remain");
    assert_eq!(g.location, gentoo, "trusted ::gentoo must NOT be evicted");
    assert_eq!(g.priority, -1000);

    // None of the hijacking sections survived.
    let names: Vec<&str> = cfg.repos.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["aaa-shadow", "gentoo"]);
    // `aaa-shadow` kept `ok-alias`, but its `gentoo` alias was stripped so it cannot shadow `::gentoo`.
    let shadow = cfg.repo("aaa-shadow").unwrap();
    assert_eq!(shadow.aliases, vec!["ok-alias"]);
    assert_eq!(cfg.repo("ok-alias").unwrap().location, aaa_shadow);

    // Sync mode (`load_sync_repos`, matching Portage `_sync_mode`) still never lets
    // any hijacking repo replace `::gentoo`, while allowing locally dirty repos to
    // keep their section name so `mortis sync` can repair them.
    let (sync_main, sync_repos, _) = load_sync_repos(&LoadOptions {
        config_root: tmp.0.clone(),
        root: tmp.0.clone(),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(sync_main, "gentoo");
    let sync_gentoo = sync_repos.iter().find(|r| r.name == "gentoo").unwrap();
    assert_eq!(sync_gentoo.location, gentoo);
    assert!(sync_repos.iter().filter(|r| r.name == "gentoo").count() == 1);
}

#[test]
fn sec1_validates_pms_repo_name_grammar_and_requires_alias_for_rename() {
    let tmp = TempRoot::new("sec1-grammar");
    let good = tmp.0.join("repos/good");
    let aliased = tmp.0.join("repos/aliased");
    let unaliased_mismatch = tmp.0.join("repos/unaliased");
    let bad_tab = tmp.0.join("repos/bad-tab");
    let bad_dash = tmp.0.join("repos/bad-dash");
    let bad_slash = tmp.0.join("repos/bad-slash");

    tmp.write("repos/good/profiles/repo_name", "good_1-repo\n");
    tmp.write(
        "repos/aliased/metadata/layout.conf",
        "masters =\nrepo-name = real-canon\naliases = sec-alias extra-alias\n",
    );
    tmp.write(
        "repos/unaliased/metadata/layout.conf",
        "masters =\nrepo-name = different-name\naliases = other-alias\n",
    );
    tmp.write(
        "repos/bad-tab/metadata/layout.conf",
        "masters =\nrepo-name = evil\t/tmp\naliases = bad-tab\n",
    );
    tmp.write("repos/bad-dash/profiles/repo_name", "-leading-dash\n");
    tmp.write("repos/bad-slash/profiles/repo_name", "bad/slash\n");

    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            concat!(
                "[DEFAULT]\nmain-repo = good_1-repo\n",
                "[good_1-repo]\nlocation = {}\n",
                "[sec-alias]\nlocation = {}\n",
                "[unaliased]\nlocation = {}\n",
                "[bad-tab]\nlocation = {}\n",
                "[bad-dash]\nlocation = {}\n",
                "[bad-slash]\nlocation = {}\n",
            ),
            good.display(),
            aliased.display(),
            unaliased_mismatch.display(),
            bad_tab.display(),
            bad_dash.display(),
            bad_slash.display(),
        ),
    );

    let cfg = load_cfg(&tmp);
    let names: Vec<&str> = cfg.repos.iter().map(|r| r.name.as_str()).collect();
    assert_eq!(names, vec!["good_1-repo", "real-canon"]);
    assert_eq!(cfg.repo("sec-alias").unwrap().name, "real-canon");
    assert_eq!(cfg.repo("extra-alias").unwrap().name, "real-canon");
    assert!(cfg.repo("different-name").is_none());
    assert!(cfg.repo("unaliased").is_none());
    assert!(cfg.repo("bad-tab").is_none());
    assert!(cfg.repo("bad-dash").is_none());
    assert!(cfg.repo("bad-slash").is_none());
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("bad-tab") && w.contains("invalid repository name")),
        "warnings: {:?}",
        cfg.warnings
    );
}

// ============================================================================
// SEC-9: `_eclasses_` path traversal & bounded O_NONBLOCK regular-file reads
// ============================================================================

#[test]
fn sec9_eclasses_path_traversal_is_rejected() {
    let tmp = TempRoot::new("sec9-eclass-traversal");
    let repo = tmp.0.join("repos/ov");

    // Place a secret file OUTSIDE `repos/ov/eclass/` at `tmp/secret.eclass`
    // and compute its exact MD5 so a vulnerable `dir.join(format!("{name}.eclass"))`
    // would validate the cache entry as fresh!
    let secret_bytes = b"SECRET=1\n";
    let secret_md5 = HashAlgo::Md5.hex_digest(secret_bytes);
    tmp.write("secret.eclass", std::str::from_utf8(secret_bytes).unwrap());

    let ebuild_bytes = b"EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n";
    let ebuild_md5 = HashAlgo::Md5.hex_digest(ebuild_bytes);
    tmp.write("repos/ov/profiles/repo_name", "ov\n");
    tmp.write("repos/ov/metadata/layout.conf", "masters =\n");
    fs::create_dir_all(repo.join("eclass")).unwrap();
    tmp.write(
        "repos/ov/app-misc/trav/trav-1.0.ebuild",
        std::str::from_utf8(ebuild_bytes).unwrap(),
    );
    tmp.write(
        "repos/ov/metadata/md5-cache/app-misc/trav-1.0",
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={ebuild_md5}\n_eclasses_=../../../secret\t{secret_md5}\n"
        ),
    );
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = ov\n[ov]\nlocation = {}\nvolatile = yes\n",
            repo.display()
        ),
    );

    let cfg = load_cfg(&tmp);
    let mut idx = load_repos(&cfg).unwrap();
    // Because `../../../secret` must be rejected by `lookup_eclass_meta`, the
    // md5-cache entry is treated as stale/invalid and NOT loaded as fresh!
    assert!(
        idx.packages.is_empty(),
        "traversal _eclasses_ entry must NOT validate fresh"
    );
    let pending = idx.take_uncached(&["app-misc/trav".parse().unwrap()]);
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].cpv.to_string(), "app-misc/trav-1.0");
}

#[test]
fn sec9_fifo_and_oversized_sparse_files_do_not_hang_or_oom() {
    let tmp = TempRoot::new("sec9-fifo-sparse");
    let repo = tmp.0.join("repos/gentoo");
    tmp.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
    // Valid md5-cache entry alongside a FIFO and a 20 MiB sparse md5-cache file.
    tmp.write(
        "repos/gentoo/metadata/md5-cache/app-misc/good-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=amd64\n",
    );
    make_fifo(&repo.join("metadata/md5-cache/app-misc/fifo-1.0"));
    make_sparse_file(
        &repo.join("metadata/md5-cache/app-misc/huge-1.0"),
        20 * 1024 * 1024,
    );
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            repo.display()
        ),
    );

    let cfg = load_cfg(&tmp);
    let repo_idx = load_repos(&cfg).unwrap();
    assert_eq!(repo_idx.packages.len(), 1);
    assert_eq!(repo_idx.packages[0].cpv.to_string(), "app-misc/good-1.0");
    assert!(
        repo_idx.warnings.iter().any(|w| w.contains("huge-1.0")),
        "expected size-limit warning for sparse file: {:?}",
        repo_idx.warnings
    );

    // Overlay scan directly opens cache files, ebuilds, and eclasses by path:
    // FIFOs and >16 MiB sparse files must fail non-blockingly without hanging or OOM.
    let ov = tmp.0.join("repos/ov");
    tmp.write("repos/ov/profiles/repo_name", "ov\n");
    tmp.write("repos/ov/metadata/layout.conf", "masters =\n");
    tmp.write(
        "repos/ov/app-misc/ovfifo/ovfifo-1.0.ebuild",
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n",
    );
    make_fifo(&ov.join("metadata/md5-cache/app-misc/ovfifo-1.0"));
    let eb_ec = b"EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n";
    let eb_ec_md5 = HashAlgo::Md5.hex_digest(eb_ec);
    tmp.write(
        "repos/ov/app-misc/ecfifo/ecfifo-1.0.ebuild",
        std::str::from_utf8(eb_ec).unwrap(),
    );
    make_fifo(&ov.join("eclass/fifoec.eclass"));
    tmp.write(
        "repos/ov/metadata/md5-cache/app-misc/ecfifo-1.0",
        &format!(
            "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_={eb_ec_md5}\n_eclasses_=fifoec\t00000000000000000000000000000000\n"
        ),
    );
    make_sparse_file(
        &ov.join("app-misc/hugeeb/hugeeb-1.0.ebuild"),
        20 * 1024 * 1024,
    );
    tmp.write(
        "repos/ov/metadata/md5-cache/app-misc/hugeeb-1.0",
        "EAPI=8\nSLOT=0\nKEYWORDS=~amd64\n_md5_=00000000000000000000000000000000\n",
    );
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n[ov]\nlocation = {}\nvolatile = yes\n",
            repo.display(),
            ov.display()
        ),
    );
    let cfg_ov = load_cfg(&tmp);
    let mut ov_idx = load_repos(&cfg_ov).unwrap();
    // Only gentoo's good-1.0 loaded fresh; all three hostile overlay entries fell through safely to uncached.
    assert_eq!(ov_idx.packages.len(), 1);
    let uncached = ov_idx.take_uncached(&[
        "app-misc/ovfifo".parse().unwrap(),
        "app-misc/ecfifo".parse().unwrap(),
        "app-misc/hugeeb".parse().unwrap(),
    ]);
    assert_eq!(uncached.len(), 3);

    // VDB: valid package + FIFO/sparse metadata & CONTENTS.
    tmp.write("var/db/pkg/app-misc/good-1.0/SLOT", "0\n");
    tmp.write(
        "var/db/pkg/app-misc/good-1.0/CONTENTS",
        "obj /usr/bin/good 00000000000000000000000000000001 100\n",
    );
    let bad_vdb_dir = tmp.0.join("var/db/pkg/app-misc/bad-1.0");
    fs::create_dir_all(&bad_vdb_dir).unwrap();
    make_fifo(&bad_vdb_dir.join("metadata"));
    make_sparse_file(&bad_vdb_dir.join("DESCRIPTION"), 20 * 1024 * 1024);
    tmp.write("var/db/pkg/app-misc/bad-1.0/SLOT", "0\n");
    make_fifo(&bad_vdb_dir.join("CONTENTS"));

    let huge_vdb_dir = tmp.0.join("var/db/pkg/app-misc/huge-1.0");
    fs::create_dir_all(&huge_vdb_dir).unwrap();
    tmp.write("var/db/pkg/app-misc/huge-1.0/SLOT", "0\n");
    make_sparse_file(&huge_vdb_dir.join("CONTENTS"), 70 * 1024 * 1024);

    assert!(read_vdb_consolidated_seed(&bad_vdb_dir).is_empty());
    let vdb = load_vdb(&tmp.0).unwrap();
    assert_eq!(vdb.len(), 3);
    assert!(
        vdb.find(&"app-misc/bad-1.0".parse().unwrap())
            .unwrap()
            .description
            .is_empty()
    );

    // `read_vdb_contents` rejects FIFO and >64 MiB sparse CONTENTS with StoreError::Parse.
    let bad_cpv: Cpv = "app-misc/bad-1.0".parse().unwrap();
    let huge_cpv: Cpv = "app-misc/huge-1.0".parse().unwrap();
    assert!(matches!(
        read_vdb_contents(&tmp.0, &bad_cpv),
        Err(StoreError::Parse { .. })
    ));
    assert!(matches!(
        read_vdb_contents(&tmp.0, &huge_cpv),
        Err(StoreError::Parse { .. })
    ));

    // Parallel owner scans skip FIFO/oversized CONTENTS cleanly without hanging or OOM.
    let owners = find_file_owners(&tmp.0, &["/usr/bin/good".to_owned()]).unwrap();
    assert_eq!(owners[0].1.len(), 1);
    assert_eq!(owners[0].1[0].cpv.to_string(), "app-misc/good-1.0");

    let owned = vdb_packages_owning(&tmp.0, &vdb, &["/usr/bin"], &[]);
    assert_eq!(owned.len(), 1);
    assert_eq!(owned[0].cpv.to_string(), "app-misc/good-1.0");
}

// ============================================================================
// SEC-10: Outer `.gpkg.tar` caps, PAX-over-GNU precedence, NUL/control bytes
// ============================================================================

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";
const GNU_MAGIC: &[u8; 8] = b"ustar  \0";

struct RejectAll;

impl SignatureVerifier for RejectAll {
    fn verify_detached(&self, _: &mut dyn Read, _: &[u8]) -> Result<(), StoreError> {
        Err(StoreError::Signature("unexpected detached verify".into()))
    }

    fn verify_cleartext(&self, _: &[u8]) -> Result<Vec<u8>, StoreError> {
        Err(StoreError::Signature("unexpected cleartext verify".into()))
    }
}

fn tar_entry(name: &str, typeflag: u8, data: &[u8], magic: &[u8; 8]) -> Vec<u8> {
    let mut hdr = [0u8; TAR_BLOCK];
    let n = name.len().min(100);
    hdr[..n].copy_from_slice(&name.as_bytes()[..n]);
    hdr[100..108].copy_from_slice(b"0000644\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].fill(b' ');
    hdr[156] = typeflag;
    hdr[257..265].copy_from_slice(magic);
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());

    let mut out = Vec::with_capacity(TAR_BLOCK + data.len().next_multiple_of(TAR_BLOCK));
    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    out.resize(out.len().next_multiple_of(TAR_BLOCK), 0);
    out
}

fn pax_record(key: &str, val: &str) -> Vec<u8> {
    let body = format!(" {key}={val}\n");
    let mut len = body.len() + 1;
    loop {
        let s = len.to_string();
        if s.len() + body.len() == len {
            return format!("{s}{body}").into_bytes();
        }
        len = s.len() + body.len();
    }
}

#[test]
fn sec10_gpkg_enforces_ext_header_and_member_caps() {
    let tmp = TempRoot::new("sec10-caps");

    // 1. 65 consecutive PAX `x` headers before a member must be rejected (> MAX_EXT_HEADERS_PER_ENTRY=64).
    let mut ext_flood = Vec::new();
    for _ in 0..65 {
        ext_flood.extend_from_slice(&tar_entry("PaxHeaders/0", b'x', b"", USTAR_MAGIC));
    }
    ext_flood.extend_from_slice(&tar_entry("p/gpkg-1", b'0', b"", USTAR_MAGIC));
    ext_flood.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let flood_path = tmp.0.join("ext-flood.gpkg.tar");
    fs::write(&flood_path, &ext_flood).unwrap();
    assert!(matches!(
        verify_gpkg(&flood_path, &RejectAll),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("extended headers")
    ));
    assert!(gpkg_has_signature(&flood_path).is_err());

    // 2. >1024 total outer tar regular members must be rejected.
    let mut many_members = Vec::new();
    many_members.extend_from_slice(&tar_entry("p/gpkg-1", b'0', b"", USTAR_MAGIC));
    for i in 0..1025 {
        many_members.extend_from_slice(&tar_entry(&format!("p/m{i}"), b'0', b"", USTAR_MAGIC));
    }
    many_members.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
    let many_path = tmp.0.join("many.gpkg.tar");
    fs::write(&many_path, &many_members).unwrap();
    assert!(matches!(
        verify_gpkg(&many_path, &RejectAll),
        Err(StoreError::Parse { ref reason, .. }) if reason.contains("maximum member count")
    ));
    assert!(gpkg_has_signature(&many_path).is_err());
}

#[test]
fn sec10_gpkg_pax_overrides_gnu_longname_and_rejects_control_bytes() {
    let tmp = TempRoot::new("sec10-pax-gnu");
    let manifest = format!(
        "DATA gpkg-1 0 BLAKE2B {}\n",
        HashAlgo::Blake2b.hex_digest(b"")
    );

    // PAX `b'x'` BEFORE GNU `b'L'`: PAX `path` MUST win (not be overwritten by GNU `b'L'`).
    let pax_then_gnu = [
        tar_entry(
            "PaxHeaders/0",
            b'x',
            &pax_record("path", "pkg-1.0/gpkg-1"),
            USTAR_MAGIC,
        ),
        tar_entry(
            "././@LongLink",
            b'L',
            b"evil-prefix/wrong-name\0",
            GNU_MAGIC,
        ),
        tar_entry("ignored", b'0', b"", USTAR_MAGIC),
        tar_entry("pkg-1.0/Manifest", b'0', manifest.as_bytes(), USTAR_MAGIC),
        vec![0u8; TAR_BLOCK * 2],
    ]
    .concat();
    let p1 = tmp.0.join("pax-then-gnu.gpkg.tar");
    fs::write(&p1, &pax_then_gnu).unwrap();
    assert!(matches!(
        verify_gpkg(&p1, &RejectAll),
        Err(StoreError::Unsigned(_))
    ));

    // GNU `b'L'` BEFORE PAX `b'x'`: PAX `path` MUST also win.
    let gnu_then_pax = [
        tar_entry(
            "././@LongLink",
            b'L',
            b"evil-prefix/wrong-name\0",
            GNU_MAGIC,
        ),
        tar_entry(
            "PaxHeaders/0",
            b'x',
            &pax_record("path", "pkg-1.0/gpkg-1"),
            USTAR_MAGIC,
        ),
        tar_entry("ignored", b'0', b"", USTAR_MAGIC),
        tar_entry("pkg-1.0/Manifest", b'0', manifest.as_bytes(), USTAR_MAGIC),
        vec![0u8; TAR_BLOCK * 2],
    ]
    .concat();
    let p2 = tmp.0.join("gnu-then-pax.gpkg.tar");
    fs::write(&p2, &gnu_then_pax).unwrap();
    assert!(matches!(
        verify_gpkg(&p2, &RejectAll),
        Err(StoreError::Unsigned(_))
    ));

    // GNU `b'L'` with multiple trailing NULs trims cleanly.
    let multi_nul = [
        tar_entry("././@LongLink", b'L', b"pkg-1.0/gpkg-1\0\0\0", GNU_MAGIC),
        tar_entry("ignored", b'0', b"", GNU_MAGIC),
        tar_entry("pkg-1.0/Manifest", b'0', manifest.as_bytes(), USTAR_MAGIC),
        vec![0u8; TAR_BLOCK * 2],
    ]
    .concat();
    let p3 = tmp.0.join("multi-nul.gpkg.tar");
    fs::write(&p3, &multi_nul).unwrap();
    assert!(matches!(
        verify_gpkg(&p3, &RejectAll),
        Err(StoreError::Unsigned(_))
    ));

    // Embedded `\0`, `\n`, `\r` in member paths MUST be rejected by `split_gpkg_path`.
    let bad_paths: [&[u8]; 3] = [
        b"pkg-1.0/gpkg-1\0smuggled",
        b"pkg-1.0/gpkg-1\n",
        b"pkg-1.0/gpkg-1\r",
    ];
    for (idx, bad) in bad_paths.iter().enumerate() {
        let tar = [
            tar_entry("././@LongLink", b'L', bad, GNU_MAGIC),
            tar_entry("ignored", b'0', b"", GNU_MAGIC),
            tar_entry("pkg-1.0/Manifest", b'0', manifest.as_bytes(), USTAR_MAGIC),
            vec![0u8; TAR_BLOCK * 2],
        ]
        .concat();
        let p = tmp.0.join(format!("bad-ctl-{idx}.gpkg.tar"));
        fs::write(&p, &tar).unwrap();
        assert!(
            matches!(verify_gpkg(&p, &RejectAll), Err(StoreError::Parse { .. })),
            "control byte path {bad:?} must be rejected"
        );
    }

    // Embedded `\0` in PAX `path` MUST also be rejected.
    let pax_nul = [
        tar_entry(
            "PaxHeaders/0",
            b'x',
            &pax_record("path", "pkg-1.0/gpkg-1\0evil"),
            USTAR_MAGIC,
        ),
        tar_entry("ignored", b'0', b"", USTAR_MAGIC),
        tar_entry("pkg-1.0/Manifest", b'0', manifest.as_bytes(), USTAR_MAGIC),
        vec![0u8; TAR_BLOCK * 2],
    ]
    .concat();
    let p_pax_nul = tmp.0.join("pax-nul.gpkg.tar");
    fs::write(&p_pax_nul, &pax_nul).unwrap();
    assert!(matches!(
        verify_gpkg(&p_pax_nul, &RejectAll),
        Err(StoreError::Parse { .. })
    ));
}

// ============================================================================
// PAR-1: `slotmove` subslot parity (`0/0 -> 1`, `0/1 -> 1`, `0/foo -> 1/foo`)
// ============================================================================

#[test]
fn par1_slotmove_matches_portage_subslot_preservation() {
    let updates = RepoUpdates {
        entries: RepoUpdates::parse_str("slotmove dev-libs/foo 0 1\n"),
    };
    let cpv: Cpv = "dev-libs/foo-1.0".parse().unwrap();

    for (orig, expected) in [
        ("0", "1"),
        ("0/0", "1"),
        ("0/1", "1"),
        ("0/foo", "1/foo"),
        ("0/75", "1/75"),
    ] {
        let got = updates.rewrite_slot(&cpv, &orig.parse::<Slot>().unwrap());
        assert_eq!(got.to_string(), expected, "slotmove {orig} -> {expected}");
    }
}

// ============================================================================
// PAR-15: USE wildcard expansion restricted to `_*` prefix patterns
// ============================================================================

#[test]
fn par15_use_wildcards_expand_only_underscore_star_patterns() {
    let tmp = TempRoot::new("par15-use-wildcards");
    let repo = tmp.0.join("repos/gentoo");
    tmp.write("repos/gentoo/profiles/repo_name", "gentoo\n");
    tmp.write("repos/gentoo/metadata/layout.conf", "masters =\n");
    tmp.write("repos/gentoo/profiles/base/eapi", "8\n");
    tmp.write(
        "repos/gentoo/profiles/base/make.defaults",
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\n",
    );
    tmp.write(
        "etc/portage/repos.conf",
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            repo.display()
        ),
    );
    symlink(
        repo.join("profiles/base"),
        tmp.0.join("etc/portage/make.profile"),
    )
    .unwrap();
    tmp.write("etc/portage/make.conf", "USE=\"* foo* bar_*\"\n");
    tmp.write(
        "etc/portage/package.use",
        "app-misc/neg-test foobar foo_a bar_a bar_b -foo* -bar_*\n",
    );

    let cfg = load_cfg(&tmp);
    let eval = UseEvaluator::new(&cfg);
    let slot: Slot = "0".parse().unwrap();
    let kws = parse_keywords("amd64").unwrap();
    let iuse = parse_iuse("foobar foo_a bar_a bar_b baz").unwrap();

    // Positive: `*` and `foo*` MUST NOT expand; ONLY `bar_*` expands `bar_a`/`bar_b`.
    let cpv_pos: Cpv = "app-misc/pos-test-1.0".parse().unwrap();
    let eff_pos = eval.eval_use(&PkgMeta {
        cpv: &cpv_pos,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &iuse,
        restrict: "",
        properties: "",
        license: "",
        build_id: None,
    });
    assert!(eff_pos.enabled.contains("bar_a"));
    assert!(eff_pos.enabled.contains("bar_b"));
    assert!(
        !eff_pos.enabled.contains("foobar"),
        "foo* must NOT expand foobar"
    );
    assert!(
        !eff_pos.enabled.contains("foo_a"),
        "foo* must NOT expand foo_a"
    );
    assert!(!eff_pos.enabled.contains("baz"), "* must NOT expand baz");

    // Negative: `-foo*` MUST NOT remove `foobar`/`foo_a`; `-bar_*` removes `bar_a`/`bar_b`.
    let cpv_neg: Cpv = "app-misc/neg-test-1.0".parse().unwrap();
    let eff_neg = eval.eval_use(&PkgMeta {
        cpv: &cpv_neg,
        slot: &slot,
        repo: Some("gentoo"),
        eapi: "8",
        keywords: &kws,
        iuse: &iuse,
        restrict: "",
        properties: "",
        license: "",
        build_id: None,
    });
    assert!(
        eff_neg.enabled.contains("foobar"),
        "-foo* must NOT strip foobar"
    );
    assert!(
        eff_neg.enabled.contains("foo_a"),
        "-foo* must NOT strip foo_a"
    );
    assert!(
        !eff_neg.enabled.contains("bar_a"),
        "-bar_* must strip bar_a"
    );
    assert!(
        !eff_neg.enabled.contains("bar_b"),
        "-bar_* must strip bar_b"
    );
}
