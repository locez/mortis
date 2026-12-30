use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::DepcleanRequest;
use mortis_pms::{Cpn, Cpv, parse_iuse, parse_keywords};
use mortis_store::cache::{PortageHydrator, RepoPkg};
use mortis_store::config::{PortageConfig, PortageSetExpander, PreservedLib, RepoConfig};
use mortis_store::use_eval::UseEvaluator;
use mortis_store::vdb::{VdbIndex, VdbPkg};

use crate::depclean::{DepcleanCtx, compute_depclean};
use crate::depclean_dynamic::{
    apply_dynamic_deps, evaluate_vdb_visibilities, substitute_live_pkg_deps,
};
use crate::depclean_libs::preserved_rebuild_consumers;
use crate::model::GroundedAtom;
use crate::updates::{ScopedUpdates, canonical_vdb_idx};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-depclean-unit-{tag}-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let p = self.0.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(&p, content).unwrap();
        p
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn mk_config() -> PortageConfig {
    let mut cfg = PortageConfig::default();
    cfg.vars.insert("ARCH".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
    cfg.vars.insert("ACCEPT_LICENSE".into(), "*".into());
    cfg.vars
        .insert("IUSE_IMPLICIT".into(), "amd64 prefix".into());
    cfg.vars
        .insert("USE_EXPAND_HIDDEN".into(), "KERNEL ELIBC".into());
    cfg.vars
        .insert("CHOST".into(), "x86_64-pc-linux-gnu".into());
    cfg.vars
        .insert("PORTAGE_ARCHLIST".into(), "amd64 x86".into());
    cfg
}

fn mk_vdb(cpv_str: &str, slot: &str) -> VdbPkg {
    let cpv: Cpv = cpv_str.parse().unwrap();
    let mut use_enabled = BTreeSet::new();
    use_enabled.insert("amd64".into());
    VdbPkg {
        cpn: cpv.cpn(),
        cpv,
        slot: slot.parse().unwrap(),
        eapi: "8".into(),
        repo: "gentoo".into(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        license: "MIT".into(),
        description: String::new(),
        homepage: String::new(),
        keywords: parse_keywords("amd64").unwrap(),
        use_enabled,
        iuse: Vec::new(),
        iuse_effective: None,
        chost: String::new(),
        counter: 1,
        build_time: 1_700_000_000,
        build_id: None,
        binpkg_md5: None,
        size: 1024,
        defined_phases: Vec::new(),
        restrict: String::new(),
        properties: String::new(),
    }
}

fn mk_repo(cpv_str: &str, slot: &str) -> RepoPkg {
    let cpv: Cpv = cpv_str.parse().unwrap();
    RepoPkg {
        cpn: cpv.cpn(),
        cpv,
        repo: "gentoo".into(),
        eapi: "8".into(),
        slot: slot.parse().unwrap(),
        keywords: parse_keywords("amd64").unwrap(),
        iuse: Vec::new(),
        depend: String::new(),
        rdepend: String::new(),
        bdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        required_use: String::new(),
        license: "MIT".into(),
        src_uri: String::new(),
        description: String::new(),
        homepage: String::new(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
        ebuild_md5: None,
    }
}

fn build_minimal_elf64_so(soname: &str) -> Vec<u8> {
    let strtab_off: usize = 64 + 56 * 2;
    let mut strtab = vec![0u8];
    let soname_idx = strtab.len() as u64;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);
    while strtab.len() % 8 != 0 {
        strtab.push(0);
    }
    let dyn_off = strtab_off + strtab.len();
    let dyn_size: usize = 16 * 3;
    let mut buf = vec![0u8; dyn_off + dyn_size];

    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1;
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
    buf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

    let put_ph = |b: &mut [u8], idx: usize, p_type: u32, off: usize, sz: usize| {
        let base = 64 + idx * 56;
        b[base..base + 4].copy_from_slice(&p_type.to_le_bytes());
        b[base + 8..base + 16].copy_from_slice(&(off as u64).to_le_bytes());
        b[base + 16..base + 24].copy_from_slice(&(off as u64).to_le_bytes());
        b[base + 32..base + 40].copy_from_slice(&(sz as u64).to_le_bytes());
        b[base + 40..base + 48].copy_from_slice(&(sz as u64).to_le_bytes());
    };
    put_ph(&mut buf, 0, 1, 0, dyn_off + dyn_size); // PT_LOAD
    put_ph(&mut buf, 1, 2, dyn_off, dyn_size); // PT_DYNAMIC
    buf[strtab_off..strtab_off + strtab.len()].copy_from_slice(&strtab);

    let put_dyn = |b: &mut [u8], idx: usize, tag: i64, val: u64| {
        let base = dyn_off + idx * 16;
        b[base..base + 8].copy_from_slice(&tag.to_le_bytes());
        b[base + 8..base + 16].copy_from_slice(&val.to_le_bytes());
    };
    put_dyn(&mut buf, 0, 5, strtab_off as u64); // DT_STRTAB
    put_dyn(&mut buf, 1, 14, soname_idx); // DT_SONAME
    put_dyn(&mut buf, 2, 0, 0); // DT_NULL
    buf
}

#[test]
fn m21_chost_and_accept_chosts_govern_depclean_tier2_visibility() {
    let mut cfg = mk_config();
    cfg.sets.selected.push("app-misc/app".into());

    let mut app = mk_vdb("app-misc/app-1.0", "0");
    app.rdepend = "dev-libs/foo".into();

    let mut foo1 = mk_vdb("dev-libs/foo-1.0", "1");
    foo1.chost = "x86_64-pc-linux-gnu".into();

    let mut foo2 = mk_vdb("dev-libs/foo-2.0", "2");
    foo2.chost = "aarch64-unknown-linux-gnu".into();

    let vdb = VdbIndex::from_packages(vec![app, foo1, foo2]);
    let req = DepcleanRequest {
        dynamic_deps: false,
        ..Default::default()
    };

    // With CHOST=x86_64-pc-linux-gnu, foo-2.0 (aarch64) is masked by CHOST (tier 1),
    // so depclean keeps foo-1.0 (tier 2) and removes foo-2.0.
    let plan = compute_depclean(&cfg, &vdb, &req, &PortageSetExpander, &PortageHydrator).unwrap();
    let removed: Vec<&str> = plan.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed, ["dev-libs/foo-2.0"]);

    // Accepting aarch64 via ACCEPT_CHOSTS regex promotes foo-2.0 back to tier 2,
    // so higher-version foo-2.0 stays kept and foo-1.0 is removed.
    cfg.vars.insert(
        "ACCEPT_CHOSTS".into(),
        "x86_64-pc-linux-gnu aarch64-.*-linux-gnu".into(),
    );
    let plan2 = compute_depclean(&cfg, &vdb, &req, &PortageSetExpander, &PortageHydrator).unwrap();
    let removed2: Vec<&str> = plan2.remove.iter().map(|e| e.cpv.as_str()).collect();
    assert_eq!(removed2, ["dev-libs/foo-1.0"]);
}

#[test]
fn m5_eapis_banned_is_qa_only_and_does_not_hide_equiv_ebuild() {
    let tmp = TempDir::new("m5-eapis-banned");
    let mut cfg = mk_config();
    let mut rc = RepoConfig {
        name: "gentoo".into(),
        location: tmp.0.clone(),
        ..Default::default()
    };
    rc.eapis_banned.insert("7".into());
    cfg.repos.push(rc);

    let mut foo = mk_vdb("dev-libs/foo-2.0", "2");
    foo.eapi = "7".into();
    let vdb = VdbIndex::from_packages(vec![foo]);

    let mut live = mk_repo("dev-libs/foo-2.0", "2");
    live.eapi = "7".into();
    let mut primary_live = HashMap::new();
    primary_live.insert(0usize, live);

    let evaluator = UseEvaluator::new(&cfg);
    let updates = ScopedUpdates::from_config(&cfg);
    let enabled = vec![BTreeSet::from(["amd64".to_owned()])];
    let vis = evaluate_vdb_visibilities(
        &cfg,
        &vdb,
        &updates,
        &evaluator,
        &enabled,
        Some(&primary_live),
        &PortageHydrator,
    );
    assert!(
        vis[0].equiv_ebuild_visible,
        "layout.conf eapis-banned must be QA-only and not mask equiv ebuild: {:?}",
        vis[0]
    );
}

#[test]
fn m6_dynamic_deps_overlays_live_eapi_and_keywords_in_depclean() {
    let tmp = TempDir::new("m6-dyn-eapi-kw");
    let repo_dir = tmp.0.join("repo");
    fs::create_dir_all(repo_dir.join("metadata/md5-cache/dev-libs")).unwrap();
    // Live ebuild stabilized foo-2.0 in-place (KEYWORDS=amd64, EAPI=8) and
    // also verify unsupported EAPI=99 does not overwrite VDB metadata.
    tmp.write(
        "repo/metadata/md5-cache/dev-libs/foo-2.0",
        "EAPI=8\nSLOT=2\nKEYWORDS=amd64\nLICENSE=MIT\n_md5_=deadbeef\n",
    );
    tmp.write(
        "repo/metadata/md5-cache/dev-libs/foo-1.0",
        "EAPI=8\nSLOT=1\nKEYWORDS=amd64\nLICENSE=MIT\n_md5_=deadbeef\n",
    );

    let mut cfg = mk_config();
    cfg.repos.push(RepoConfig {
        name: "gentoo".into(),
        location: repo_dir,
        ..Default::default()
    });
    cfg.sets.selected.push("app-misc/app".into());

    let mut app = mk_vdb("app-misc/app-1.0", "0");
    app.rdepend = "dev-libs/foo".into();

    let foo1 = mk_vdb("dev-libs/foo-1.0", "1");
    let mut foo2 = mk_vdb("dev-libs/foo-2.0", "2");
    foo2.eapi = "7".into();
    foo2.keywords = parse_keywords("~amd64").unwrap();

    // Direct substitution check: live EAPI & KEYWORDS are overlaid.
    let live2 = mk_repo("dev-libs/foo-2.0", "2");
    let updates = ScopedUpdates::from_config(&cfg);
    let sub = substitute_live_pkg_deps(&foo2, &live2, updates.for_repo(Some("gentoo"))).unwrap();
    assert_eq!(sub.eapi, "8");
    assert_eq!(sub.keywords, parse_keywords("amd64").unwrap());

    // Unsupported live EAPI returns None (leaves VDB EAPI/KEYWORDS untouched).
    let mut bad_live = live2;
    bad_live.eapi = "99".into();
    assert!(substitute_live_pkg_deps(&foo2, &bad_live, updates.for_repo(Some("gentoo"))).is_none());

    let vdb = VdbIndex::from_packages(vec![app, foo1, foo2]);
    let (eff_vdb, _) = apply_dynamic_deps(&cfg, &vdb, &PortageHydrator);
    assert_eq!(eff_vdb.packages[2].eapi, "8");
    assert_eq!(
        eff_vdb.packages[2].keywords,
        parse_keywords("amd64").unwrap()
    );

    // With --dynamic-deps=y, foo-2.0 inherits live KEYWORDS=amd64 (tier 3) and beats foo-1.0.
    let plan_dyn = compute_depclean(
        &cfg,
        &vdb,
        &DepcleanRequest {
            dynamic_deps: true,
            ..Default::default()
        },
        &PortageSetExpander,
        &PortageHydrator,
    )
    .unwrap();
    assert_eq!(
        plan_dyn
            .remove
            .iter()
            .map(|e| e.cpv.as_str())
            .collect::<Vec<_>>(),
        ["dev-libs/foo-1.0"]
    );

    // With --dynamic-deps=n, stale VDB KEYWORDS=~amd64 keeps foo-2.0 at tier 1,
    // so stable foo-1.0 stays kept and foo-2.0 is removed.
    let plan_static = compute_depclean(
        &cfg,
        &vdb,
        &DepcleanRequest {
            dynamic_deps: false,
            ..Default::default()
        },
        &PortageSetExpander,
        &PortageHydrator,
    )
    .unwrap();
    assert_eq!(
        plan_static
            .remove
            .iter()
            .map(|e| e.cpv.as_str())
            .collect::<Vec<_>>(),
        ["dev-libs/foo-2.0"]
    );
}

#[test]
fn m1_depclean_ignores_stale_vdb_iuse_effective_and_handles_eapi_lt5_vs_ge5() {
    let mut cfg = mk_config();
    cfg.vars
        .insert("IUSE_IMPLICIT".into(), "amd64 new_implicit".into());

    // 1. EAPI 8 pkg with stale on-disk IUSE_EFFECTIVE mentioning retired_implicit
    //    and omitting current-profile new_implicit.
    let mut dep = mk_vdb("dev-libs/dep-1.0", "0");
    dep.iuse_effective = Some(BTreeSet::from([
        "amd64".to_owned(),
        "retired_implicit".to_owned(),
    ]));
    dep.use_enabled.insert("built_only_flag".into());

    // 2. EAPI 4 pkg with stale/noise USE flag NOT in explicit IUSE or profile implicit.
    let mut old = mk_vdb("app-misc/old-1.0", "0");
    old.eapi = "4".into();
    old.iuse = parse_iuse("ssl").unwrap();
    old.use_enabled = BTreeSet::from([
        "amd64".to_owned(),
        "ssl".to_owned(),
        "kernel_linux".to_owned(),
        "stale_noise".to_owned(),
    ]);

    let vdb = VdbIndex::from_packages(vec![dep, old]);
    let ctx = DepcleanCtx::new(&cfg, &vdb, true, None, &PortageHydrator);

    let empty = BTreeSet::new();
    let atom_new =
        GroundedAtom::from_dep_atom(&"dev-libs/dep[-new_implicit]".parse().unwrap(), &empty);
    let atom_retired =
        GroundedAtom::from_dep_atom(&"dev-libs/dep[-retired_implicit]".parse().unwrap(), &empty);
    let atom_built =
        GroundedAtom::from_dep_atom(&"dev-libs/dep[built_only_flag]".parse().unwrap(), &empty);

    assert!(
        ctx.vdb_matches_atom(0, &atom_new),
        "current-profile implicit flag must match [-new_implicit] despite stale on-disk IUSE_EFFECTIVE"
    );
    assert!(
        !ctx.vdb_matches_atom(0, &atom_retired),
        "retired flag only in stale on-disk IUSE_EFFECTIVE must not satisfy [-retired_implicit]"
    );
    assert!(
        ctx.vdb_matches_atom(0, &atom_built),
        "EAPI 8 built USE flag must remain valid (Portage bug #640318)"
    );

    let old_enabled = ctx.enabled_use(1);
    assert!(old_enabled.contains("ssl"));
    assert!(old_enabled.contains("kernel_linux"));
    assert!(
        !old_enabled.contains("stale_noise"),
        "EAPI 4 must filter irrelevant built USE flags: {old_enabled:?}"
    );
}

#[test]
fn m9_canonical_vdb_idx_prefers_highest_counter_over_higher_version() {
    let cfg = mk_config();
    let updates = ScopedUpdates::from_config(&cfg);

    let mut v2_old = mk_vdb("dev-libs/foo-2.0", "0");
    v2_old.counter = 10;
    let mut v1_new = mk_vdb("dev-libs/foo-1.0", "0");
    v1_new.counter = 20;

    let vdb = VdbIndex::from_packages(vec![v2_old.clone(), v1_new.clone()]);
    let cpn: Cpn = "dev-libs/foo".parse().unwrap();
    assert_eq!(
        canonical_vdb_idx(&vdb, &updates, None, &cpn, "0"),
        Some(1),
        "higher COUNTER (foo-1.0, counter=20) must win over higher version (foo-2.0, counter=10)"
    );

    // Equal COUNTER deterministically breaks ties by higher version.
    let mut v2_eq = v2_old;
    v2_eq.counter = 20;
    let vdb_tie = VdbIndex::from_packages(vec![v1_new, v2_eq]);
    assert_eq!(
        canonical_vdb_idx(&vdb_tie, &updates, None, &cpn, "0"),
        Some(1),
        "equal COUNTER must tie-break to higher version"
    );
}

#[test]
fn m2_depclean_lib_check_uses_vdb_provides_requires_without_individual_files() {
    use std::os::unix::fs::MetadataExt;

    let tmp = TempDir::new("m2-vdb-provides");
    // Create Portage 3.0.83 consolidated-only `#format=1` metadata files
    // without individual `NEEDED.ELF.2` / `PROVIDES` / `REQUIRES` files.
    let write_consolidated = |rel: &str, body: &str| {
        let dir = tmp.0.join("var/db/pkg").join(rel);
        fs::create_dir_all(&dir).unwrap();
        let meta_path = dir.join("metadata");
        // Write placeholder first so dir mtime settles, then re-stamp with exact dir_mtime.
        fs::write(&meta_path, "").unwrap();
        let st = fs::metadata(&dir).unwrap();
        let ns = i128::from(st.mtime()) * 1_000_000_000 + i128::from(st.mtime_nsec());
        fs::write(&meta_path, format!("#format=1\n#dir_mtime={ns}\n{body}")).unwrap();
    };
    write_consolidated(
        "app-misc/app-1.0",
        "EAPI=8\nSLOT=0\nREQUIRES=x86_64: libfoo.so.1\n",
    );
    write_consolidated(
        "dev-libs/libfoo-1.0",
        "EAPI=8\nSLOT=0\nPROVIDES=x86_64: libfoo.so.1\n",
    );

    let mut cfg = mk_config();
    cfg.root = tmp.0.clone();
    cfg.sets.selected.push("app-misc/app".into());

    let app = mk_vdb("app-misc/app-1.0", "0");
    let libfoo = mk_vdb("dev-libs/libfoo-1.0", "0");
    let vdb = VdbIndex::from_packages(vec![app, libfoo]);

    let plan = compute_depclean(
        &cfg,
        &vdb,
        &DepcleanRequest {
            dynamic_deps: false,
            ..Default::default()
        },
        &PortageSetExpander,
        &PortageHydrator,
    )
    .unwrap();
    assert!(
        plan.remove.is_empty(),
        "libfoo must be protected via consolidated #format=1 PROVIDES/REQUIRES without individual disk files; got {:?}",
        plan.remove
    );
    assert!(
        plan.warnings
            .iter()
            .any(|w| w.contains("depclean-lib-check") && w.contains("libfoo.so.1")),
        "expected depclean-lib-check warning, got {:?}",
        plan.warnings
    );
}

#[test]
fn bug406837_preserved_rebuild_ignores_redirected_symlink_and_honors_intra_entry_symlink() {
    let tmp = TempDir::new("bug406837");
    tmp.write("etc/ld.so.conf", "/usr/lib64\n");

    // 1. Live library in another dir + redirected preserved symlink pointing to it.
    tmp.write(
        "usr/lib64/live/libredir.so.1.2",
        build_minimal_elf64_so("libredir.so.1"),
    );
    symlink(
        "/usr/lib64/live/libredir.so.1.2",
        tmp.0.join("usr/lib64/libredir.so.1"),
    )
    .unwrap();

    // 2. Genuine preserved regular file + intra-entry SONAME symlink in the same entry.
    tmp.write(
        "usr/lib64/libreal.so.1.0",
        build_minimal_elf64_so("libreal.so.1"),
    );
    symlink("libreal.so.1.0", tmp.0.join("usr/lib64/libreal.so.1")).unwrap();

    // Consumers in VDB.
    tmp.write(
        "var/db/pkg/app-misc/redir-app-1.0/NEEDED.ELF.2",
        "X86_64;/usr/bin/redir-app;;;libredir.so.1;x86_64\n",
    );
    tmp.write(
        "var/db/pkg/app-misc/real-app-1.0/NEEDED.ELF.2",
        "X86_64;/usr/bin/real-app;;;libreal.so.1;x86_64\n",
    );

    let mut cfg = mk_config();
    cfg.root = tmp.0.clone();
    cfg.sets.preserved_rebuild = vec![
        PreservedLib {
            key: "dev-libs/redir:0".into(),
            cpv: "dev-libs/redir-1.0".into(),
            counter: "1".into(),
            // Only the redirected symlink remains; its target is NOT a preserved regular file here.
            paths: vec!["/usr/lib64/libredir.so.1".into()],
        },
        PreservedLib {
            key: "dev-libs/real:0".into(),
            cpv: "dev-libs/real-1.0".into(),
            counter: "2".into(),
            paths: vec![
                "/usr/lib64/libreal.so.1.0".into(),
                "/usr/lib64/libreal.so.1".into(),
            ],
        },
    ];

    let vdb = VdbIndex::from_packages(vec![
        mk_vdb("app-misc/redir-app-1.0", "0"),
        mk_vdb("app-misc/real-app-1.0", "0"),
    ]);

    let consumers = preserved_rebuild_consumers(&cfg, &vdb);
    assert_eq!(
        consumers,
        vec![1],
        "redirected symlink (bug #406837) must be ignored while intra-entry symlink + regular file still flags real-app"
    );
}
