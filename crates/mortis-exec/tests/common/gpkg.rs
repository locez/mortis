//! Synthetic GLEP 78 `.gpkg.tar`, minimal ELF64 builder, and Portage 3.0.83
//! VDB / filesystem differential-parity helpers for `mortis-exec` tests.

#![allow(dead_code, unreachable_pub)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use mortis_exec::admission::HostProbe;
use mortis_exec::{
    BinpkgMergeTask, BoxFuture, BuildRunner, ExecError, ExecEventSink, FinalizeOutcome,
    MergeOutcome, MergeProvider, MergedSummary, NativeMergeProvider, PortageMergeConfig,
    PortageMergeProvider, Scheduler, StagedBuild, WorldDeselect, WorldTargets,
};
use mortis_kernel::Capabilities;
use mortis_merge::{BinpkgMergeInput, MergeConfig, MergeFeatures, PreparedBinpkg};
use mortis_plan::{ActionKind, DepEdgeKind, ExecOptions, ExecReport, PlannedAction, PlannedDep};
use mortis_pms::{Cpv, Slot, parse_keywords};
use mortis_solver::SolverData;
use mortis_store::digest::HashAlgo;
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};

use super::{
    CpvHook, Gate, MockRunner, StaticProbe, TraceSink, TraceState, action, ample_metrics,
    empty_solver_data, plan,
};

pub const DEMO_INFO_FILE: &[u8] = b"This is demo.info, produced by test.\n\n\
INFO-DIR-SECTION Miscellaneous\n\
START-INFO-DIR-ENTRY\n\
* Demo: (demo).                 A minimal demo info entry.\n\
END-INFO-DIR-ENTRY\n\n\
File: demo.info,  Node: Top,  Up: (dir)\n";

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";

/// Valid bzip2-compressed `# empty env\n` payload required by Portage 3.0.83's
/// `BinpkgEnvExtractor` during `PortageMergeProvider::merge_binpkg`.
const EMPTY_ENV_BZ2: &[u8] = &[
    66, 90, 104, 57, 49, 65, 89, 38, 83, 89, 167, 138, 216, 239, 0, 0, 1, 209, 128, 0, 16, 72, 0,
    2, 3, 69, 32, 32, 0, 33, 161, 160, 200, 64, 12, 17, 102, 198, 13, 73, 248, 187, 146, 41, 194,
    132, 133, 60, 86, 199, 120,
];

#[derive(Default)]
struct TarBuilder(Vec<u8>);

impl TarBuilder {
    fn entry(&mut self, name: &str, typeflag: u8, mode: u32, linkname: &str, data: &[u8]) {
        let mut hdr = [0u8; TAR_BLOCK];
        let nb = name.as_bytes();
        assert!(nb.len() <= 100, "tar member name too long: {name}");
        hdr[..nb.len()].copy_from_slice(nb);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        let lb = linkname.as_bytes();
        assert!(lb.len() <= 100, "tar linkname too long: {linkname}");
        hdr[157..157 + lb.len()].copy_from_slice(lb);
        hdr[257..265].copy_from_slice(USTAR_MAGIC);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&hdr);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.entry(name, b'0', mode, "", data);
    }

    fn symlink(&mut self, name: &str, target: &str) {
        self.entry(name, b'2', 0o777, target, &[]);
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

pub enum PkgItem<'a> {
    File(&'a str, u32, &'a [u8]),
    Symlink(&'a str, &'a str),
}

/// Minimal pure-Rust RFC 1952 gzip encoder using DEFLATE stored blocks
/// (zero external crates or subprocesses; 100% compatible with Portage `gzip`).
fn gzip_store(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() + 32);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0x00, 0, 0, 0, 0, 0x00, 0x03]);
    let mut offset = 0usize;
    loop {
        let remaining = data.len().saturating_sub(offset);
        let chunk_len = remaining.min(65_535);
        let is_final = offset + chunk_len >= data.len();
        out.push(u8::from(is_final));
        let len = chunk_len as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(&data[offset..offset + chunk_len]);
        offset += chunk_len;
        if is_final {
            break;
        }
    }
    let mut crc = 0xffff_ffffu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xedb8_8320
            } else {
                crc >> 1
            };
        }
    }
    out.extend_from_slice(&(!crc).to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
}

/// Builds a valid GLEP 78 `.gpkg.tar` (gzip-compressed inner tarballs)
/// compatible with both Portage 3.0.83 (`portage.gpkg`) and `mortis-merge`.
pub fn build_gpkg(
    dest: &Path,
    cpv: &str,
    slot: &str,
    extra_meta: &[(&str, &str)],
    items: &[PkgItem<'_>],
) -> PathBuf {
    let (cat, pf) = cpv.split_once('/').unwrap();
    let mut meta_tar = TarBuilder::default();
    let ebuild_body = format!(
        "EAPI=8\nDESCRIPTION=\"synthetic test pkg {pf}\"\nSLOT=\"{slot}\"\nKEYWORDS=\"amd64\"\n"
    );
    let total_size: usize = items
        .iter()
        .map(|it| match it {
            PkgItem::File(_, _, data) => data.len(),
            PkgItem::Symlink(_, _) => 0,
        })
        .sum();
    let size_str = total_size.to_string();
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", slot),
        ("SIZE", size_str.as_str()),
        ("EAPI", "8"),
        ("DEFINED_PHASES", "-"),
        ("BUILD_TIME", "1700000000"),
        ("CHOST", "x86_64-pc-linux-gnu"),
        ("KEYWORDS", "amd64"),
        ("LICENSE", "MIT"),
        ("DESCRIPTION", "synthetic test pkg"),
        ("RDEPEND", ""),
        ("DEPEND", ""),
        ("BDEPEND", ""),
        ("USE", ""),
        ("IUSE", ""),
        ("repository", "gentoo"),
    ] {
        if extra_meta.iter().any(|&(ek, _)| ek == k) {
            continue;
        }
        meta_tar.file(&format!("metadata/{k}"), 0o644, format!("{v}\n").as_bytes());
    }
    for &(k, v) in extra_meta {
        if v.is_empty() {
            continue;
        }
        meta_tar.file(&format!("metadata/{k}"), 0o644, v.as_bytes());
    }
    meta_tar.file(
        &format!("metadata/{pf}.ebuild"),
        0o644,
        ebuild_body.as_bytes(),
    );
    meta_tar.file("metadata/environment.bz2", 0o644, EMPTY_ENV_BZ2);
    let meta_gz = gzip_store(&meta_tar.finish());

    let mut img_tar = TarBuilder::default();
    for item in items {
        match *item {
            PkgItem::File(rel, mode, data) => {
                img_tar.file(
                    &format!("image/{}", rel.trim_start_matches('/')),
                    mode,
                    data,
                );
            }
            PkgItem::Symlink(rel, target) => {
                img_tar.symlink(&format!("image/{}", rel.trim_start_matches('/')), target);
            }
        }
    }
    let img_gz = gzip_store(&img_tar.finish());

    let mut manifest = String::new();
    let mut outer = TarBuilder::default();
    for (name, data) in [
        ("gpkg-1", &b""[..]),
        ("metadata.tar.gz", &meta_gz[..]),
        ("image.tar.gz", &img_gz[..]),
    ] {
        let b2 = HashAlgo::Blake2b.hex_digest(data);
        let s512 = HashAlgo::Sha512.hex_digest(data);
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {b2} SHA512 {s512}\n",
            data.len()
        ));
        outer.file(&format!("{pf}/{name}"), 0o644, data);
    }
    outer.file(&format!("{pf}/Manifest"), 0o644, manifest.as_bytes());

    fs::create_dir_all(dest.parent().unwrap()).unwrap();
    fs::write(dest, outer.finish()).unwrap();
    dest.to_path_buf()
}

/// Builds a minimal valid ELF64 x86_64 LE image with `PT_DYNAMIC` entries for
/// `DT_SONAME` and `DT_NEEDED`.
pub fn build_elf64_le(e_type: u16, soname: Option<&str>, needed: &[&str]) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let mut add = |s: &str| -> u64 {
        let off = strtab.len() as u64;
        strtab.extend_from_slice(s.as_bytes());
        strtab.push(0);
        off
    };
    let soname_off = soname.map(&mut add);
    let mut dyns: Vec<(u64, u64)> = needed.iter().map(|s| (1, add(s))).collect();
    if let Some(o) = soname_off {
        dyns.push((14, o));
    }
    let (ehdr_sz, phdr_sz, phnum) = (64usize, 56usize, 2usize);
    let dyn_off = ehdr_sz + phnum * phdr_sz;
    let dyn_sz = (dyns.len() + 3) * 16;
    let strtab_off = dyn_off + dyn_sz;
    let vaddr = 0x40_0000u64;
    let total = strtab_off + strtab.len();
    dyns.extend([
        (5, vaddr + strtab_off as u64),
        (10, strtab.len() as u64),
        (0, 0),
    ]);

    let put_u16 =
        |buf: &mut [u8], o: usize, v: u16| buf[o..o + 2].copy_from_slice(&v.to_le_bytes());
    let put_u64 =
        |buf: &mut [u8], o: usize, v: u64| buf[o..o + 8].copy_from_slice(&v.to_le_bytes());
    let mut b = vec![0u8; total];
    b[0..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
    put_u16(&mut b, 16, e_type);
    put_u16(&mut b, 18, 62);
    b[20] = 1;
    put_u64(&mut b, 32, ehdr_sz as u64);
    put_u16(&mut b, 52, ehdr_sz as u16);
    put_u16(&mut b, 54, phdr_sz as u16);
    put_u16(&mut b, 56, phnum as u16);
    for (idx, (ptype, off, va, sz)) in [
        (1u32, 0u64, vaddr, total as u64),
        (2, dyn_off as u64, vaddr + dyn_off as u64, dyn_sz as u64),
    ]
    .into_iter()
    .enumerate()
    {
        let base = ehdr_sz + idx * phdr_sz;
        b[base..base + 4].copy_from_slice(&ptype.to_le_bytes());
        put_u64(&mut b, base + 8, off);
        put_u64(&mut b, base + 16, va);
        put_u64(&mut b, base + 32, sz);
        put_u64(&mut b, base + 40, sz);
    }
    for (i, (tag, val)) in dyns.into_iter().enumerate() {
        put_u64(&mut b, dyn_off + i * 16, tag);
        put_u64(&mut b, dyn_off + i * 16 + 8, val);
    }
    b[strtab_off..].copy_from_slice(&strtab);
    b
}

pub fn local_binpkg_entry(cpv: &str, slot: &str, path: PathBuf) -> BinpkgEntry {
    let parsed: Cpv = cpv.parse().unwrap();
    let cpn = parsed.cpn();
    BinpkgEntry {
        cpv: parsed,
        cpn,
        slot: slot.parse::<Slot>().unwrap(),
        build_id: None,
        build_time: 1_700_000_000,
        mtime: None,
        size: Some(0),
        digests: BTreeMap::new(),
        path,
        base_uri: None,
        cross_origin_uri: false,
        binhost: None,
        is_remote: false,
        verify_signature: None,
        chost: None,
        repo: "gentoo".into(),
        eapi: "8".into(),
        keywords: parse_keywords("amd64").unwrap(),
        iuse: Vec::new(),
        iuse_effective: None,
        use_enabled: BTreeSet::new(),
        rdepend: String::new(),
        idepend: String::new(),
        pdepend: String::new(),
        depend: String::new(),
        bdepend: String::new(),
        license: "MIT".into(),
        restrict: String::new(),
        properties: String::new(),
        defined_phases: Vec::new(),
    }
}

pub fn solver_data_with_binpkgs(
    root: &Path,
    tmpdir: &Path,
    entries: Vec<BinpkgEntry>,
) -> SolverData {
    let mut data = empty_solver_data();
    data.config.root = root.to_path_buf();
    data.config.config_root = root.to_path_buf();
    data.config.vars.insert(
        "PORTAGE_TMPDIR".into(),
        tmpdir.to_string_lossy().into_owned(),
    );
    data.binpkgs = BinpkgIndex::from_packages(entries);
    data
}

pub fn make_merge_config(root: &Path, cfg_root: &Path, tmpdir: &Path) -> MergeConfig {
    MergeConfig {
        root: root.to_path_buf(),
        eroot: root.to_path_buf(),
        config_root: cfg_root.to_path_buf(),
        vdb_dir: root.join("var/db/pkg"),
        tmpdir: tmpdir.to_path_buf(),
        config_protect: vec!["/etc".into()],
        config_protect_mask: vec!["/etc/env.d".into()],
        collision_ignore: Vec::new(),
        xattr_exclude: Vec::new(),
        install_mask: Vec::new(),
        has_user_bashrc: false,
        features: MergeFeatures::default(),
    }
}

pub fn make_caps(
    trace: &Arc<TraceState>,
    merger: Arc<dyn MergeProvider>,
    probe: Arc<StaticProbe>,
    world_targets: Vec<String>,
    world_deselect: Vec<String>,
) -> Capabilities {
    let mut caps = Capabilities::default();
    caps.provide(Arc::new(MockRunner::new(Arc::clone(trace))) as Arc<dyn BuildRunner>)
        .unwrap();
    caps.provide(merger).unwrap();
    caps.provide(Arc::new(TraceSink::new(Arc::clone(trace))) as Arc<dyn ExecEventSink>)
        .unwrap();
    caps.provide(probe as Arc<dyn HostProbe>).unwrap();
    if !world_targets.is_empty() {
        caps.provide(WorldTargets(world_targets)).unwrap();
    }
    if !world_deselect.is_empty() {
        caps.provide(WorldDeselect(world_deselect)).unwrap();
    }
    caps
}

/// Counts live per-operation staging trees (`<tmpdir>/mortis-merge-*`).
pub fn count_staging_dirs(tmpdir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(tmpdir) else {
        return 0;
    };
    entries
        .flatten()
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|name| name.starts_with("mortis-merge-"))
        })
        .count()
}

pub fn dep(target_index: usize, kind: DepEdgeKind) -> PlannedDep {
    PlannedDep {
        target_index,
        kind,
        satisfied_by_vdb: false,
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum FsNode {
    Dir(u32),
    File(u32, Vec<u8>),
    Symlink(String),
}

pub fn snapshot_merged_fs(root: &Path) -> BTreeMap<String, FsNode> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, FsNode>) {
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        for entry in rd.flatten() {
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            if rel == "var"
                || rel.starts_with("var/")
                || matches!(
                    rel.as_str(),
                    "tmp"
                        | "etc/env.d"
                        | "etc/ld.so.conf"
                        | "etc/ld.so.cache"
                        | "etc/profile.env"
                        | "etc/csh.env"
                        | "etc/environment.d"
                        | "etc/environment.d/10-gentoo-env.conf"
                )
            {
                continue;
            }
            let meta = fs::symlink_metadata(&path).unwrap();
            let ft = meta.file_type();
            if ft.is_symlink() {
                let target = fs::read_link(&path).unwrap().to_string_lossy().into_owned();
                out.insert(rel, FsNode::Symlink(target));
            } else if ft.is_dir() {
                out.insert(rel, FsNode::Dir(meta.permissions().mode() & 0o7777));
                walk(base, &path, out);
            } else if ft.is_file() {
                out.insert(
                    rel,
                    FsNode::File(meta.permissions().mode() & 0o7777, fs::read(&path).unwrap()),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

pub fn parse_contents_entries(path: &Path) -> BTreeSet<(String, String)> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|line| {
            let mut parts = line.split_whitespace();
            let kind = parts.next().unwrap().to_owned();
            let p = parts.next().unwrap().to_owned();
            (kind, p)
        })
        .collect()
}

pub fn parse_metadata_kv(path: &Path) -> (bool, BTreeMap<String, String>) {
    let text = fs::read_to_string(path).unwrap();
    let mut has_format_1 = false;
    let mut kv = BTreeMap::new();
    for line in text.lines() {
        if line == "#format=1" {
            has_format_1 = true;
        } else if line.starts_with('#') {
            continue;
        } else if let Some((k, v)) = line.split_once('=') {
            kv.insert(k.to_owned(), v.to_owned());
        }
    }
    (has_format_1, kv)
}

pub fn parse_preserved_registry(path: &Path) -> BTreeMap<String, (String, BTreeSet<String>)> {
    let raw: serde_json::Value = serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap();
    let mut out = BTreeMap::new();
    for (slot_key, arr) in raw.as_object().unwrap() {
        let items = arr.as_array().unwrap();
        let cpv = items[0].as_str().unwrap().to_owned();
        let paths: BTreeSet<String> = items[2]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_str().unwrap().to_owned())
            .collect();
        out.insert(slot_key.clone(), (cpv, paths));
    }
    out
}

pub fn strip_root_prefix(root: &Path, paths: &[String]) -> Vec<String> {
    let canon_root = fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let mut out: Vec<String> = paths
        .iter()
        .map(|p| {
            let pp = Path::new(p);
            pp.strip_prefix(&canon_root)
                .or_else(|_| pp.strip_prefix(root))
                .map(|r| format!("/{}", r.to_string_lossy()))
                .unwrap_or_else(|_| p.clone())
        })
        .collect();
    out.sort();
    out.dedup();
    out
}

pub fn make_no_python_native_provider(
    root: &Path,
    cfg_root: &Path,
    tmpdir: &Path,
) -> Arc<NativeMergeProvider> {
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: PathBuf::from("/nonexistent/python3-must-not-run"),
        config_root: cfg_root.to_path_buf(),
        root: root.to_path_buf(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    Arc::new(NativeMergeProvider::new(
        make_merge_config(root, cfg_root, tmpdir),
        daemon,
        None,
        BTreeMap::new(),
        false,
    ))
}

pub fn mock_finalize_provider(
    dir: &Path,
    root: &Path,
    tmpdir: &Path,
    recorded: &str,
) -> (Arc<NativeMergeProvider>, PathBuf) {
    let fake_py = dir.join("fake-py.sh");
    let daemon_log = dir.join("daemon.jsonl");
    fs::write(
        &fake_py,
        format!(
            "#!/bin/sh\n\
             while IFS= read -r line; do\n\
               printf '%s\\n' \"$line\" >> \"{}\"\n\
               case \"$line\" in\n\
                 *'\"cmd\":\"quit\"'*) printf '{{\"ok\":true,\"notices\":[]}}\\n'; exit 0 ;;\n\
                 *) mkdir -p \"{}/etc\" && : > \"{}/etc/profile.env\" && : > \"{}/etc/csh.env\"; \
                    printf '{{\"ok\":true,\"notices\":[\"env-update-ran\"],\"recorded_world\":[\"{}\"]}}\\n' ;;\n\
               esac\n\
             done\n",
            daemon_log.display(),
            root.display(),
            root.display(),
            root.display(),
            recorded
        ),
    )
    .unwrap();
    fs::set_permissions(&fake_py, Permissions::from_mode(0o755)).unwrap();
    let daemon = PortageMergeProvider::new(PortageMergeConfig {
        python_bin: fake_py,
        config_root: root.to_path_buf(),
        root: root.to_path_buf(),
        eprefix: String::new(),
        binrepo_verify_signature: BTreeMap::new(),
        portage_tmpdir: None,
    });
    let provider = Arc::new(NativeMergeProvider::new(
        make_merge_config(root, root, tmpdir),
        daemon,
        None,
        BTreeMap::new(),
        false,
    ));
    (provider, daemon_log)
}

pub fn run_one_binpkg(
    runtime: &tokio::runtime::Runtime,
    data: &SolverData,
    provider: Arc<dyn MergeProvider>,
    cpv: &str,
    world_atom: &str,
) -> ExecReport {
    let trace = TraceState::new();
    let caps = make_caps(
        &trace,
        provider,
        StaticProbe::new(ample_metrics()),
        vec![world_atom.into()],
        Vec::new(),
    );
    let sched = Scheduler::new(
        ExecOptions {
            jobs: 2,
            ..ExecOptions::default()
        },
        Arc::new(AtomicBool::new(false)),
    );
    let rep = runtime
        .block_on(sched.run(data, &plan(vec![action(ActionKind::Binpkg, cpv)]), &caps))
        .unwrap();
    assert!(rep.is_success(), "wave for {cpv} failed: {rep:#?}");
    rep
}

pub fn build_six_tiny_gpkgs(base: &Path) -> (Vec<BinpkgEntry>, Vec<PlannedAction>) {
    let mut entries = Vec::new();
    let mut actions = Vec::new();
    for i in 0..6 {
        let cpv = format!("app-misc/pkg{i}-1.0");
        let path = build_gpkg(
            &base.join(format!("app-misc/pkg{i}-1.0.gpkg.tar")),
            &cpv,
            "0",
            &[],
            &[PkgItem::File(
                &format!("usr/bin/pkg{i}"),
                0o755,
                format!("pkg-{i}\n").as_bytes(),
            )],
        );
        entries.push(local_binpkg_entry(&cpv, "0", path));
        actions.push(action(ActionKind::Binpkg, &cpv));
    }
    (entries, actions)
}

pub struct InstrumentedStagingMerger {
    pub cfg: MergeConfig,
    pub trace: Arc<TraceState>,
    pub active_prepare: AtomicUsize,
    pub max_active_prepare: AtomicUsize,
    pub active_commit: AtomicUsize,
    pub max_active_commit: AtomicUsize,
    pub committed_order: Mutex<Vec<String>>,
    pub fallback_merged: Mutex<Vec<String>>,
    pub require_overlap_gate: Option<Arc<Gate>>,
    pub prepare_gates: BTreeMap<String, Arc<Gate>>,
    pub fail_prepare: BTreeMap<String, String>,
    pub fallback_to_merge: BTreeSet<String>,
    pub on_commit_start: Option<CpvHook>,
    pub commit_delay: Duration,
}

impl InstrumentedStagingMerger {
    pub fn new(cfg: MergeConfig, trace: Arc<TraceState>) -> Self {
        Self {
            cfg,
            trace,
            active_prepare: AtomicUsize::new(0),
            max_active_prepare: AtomicUsize::new(0),
            active_commit: AtomicUsize::new(0),
            max_active_commit: AtomicUsize::new(0),
            committed_order: Mutex::new(Vec::new()),
            fallback_merged: Mutex::new(Vec::new()),
            require_overlap_gate: None,
            prepare_gates: BTreeMap::new(),
            fail_prepare: BTreeMap::new(),
            fallback_to_merge: BTreeSet::new(),
            on_commit_start: None,
            commit_delay: Duration::ZERO,
        }
    }
}

impl MergeProvider for InstrumentedStagingMerger {
    fn supports_parallel_binpkg_staging(&self) -> bool {
        true
    }

    fn prepare_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<Option<PreparedBinpkg>, ExecError>> {
        Box::pin(async move {
            struct Guard<'a>(&'a AtomicUsize);
            impl Drop for Guard<'_> {
                fn drop(&mut self) {
                    self.0.fetch_sub(1, Ordering::SeqCst);
                }
            }
            let cur = self.active_prepare.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active_prepare.fetch_max(cur, Ordering::SeqCst);
            let _guard = Guard(&self.active_prepare);

            if let Some(gate) = &self.require_overlap_gate {
                if cur >= 2 {
                    gate.open();
                }
                gate.wait(&format!("overlap:{}", task.cpv)).await;
            }
            if let Some(gate) = self.prepare_gates.get(&task.cpv) {
                gate.wait(&format!("prepare:{}", task.cpv)).await;
            }
            if let Some(msg) = self.fail_prepare.get(&task.cpv) {
                return Err(ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: msg.clone(),
                });
            }
            if self.fallback_to_merge.contains(&task.cpv) {
                self.trace.push(format!("prepare_none:{}", task.cpv));
                return Ok(None);
            }

            let input = BinpkgMergeInput {
                cpv: task.cpv.clone(),
                slot: task.slot.clone(),
                pkg_path: task.pkg_path.clone(),
                build_id: task.build_id,
                repo: task.repo.clone(),
                defined_phases: Vec::new(),
            };
            let prepared =
                mortis_merge::prepare_binpkg(&self.cfg, &input).map_err(|e| ExecError::Merge {
                    cpv: task.cpv.clone(),
                    message: e.to_string(),
                })?;
            self.trace.push(format!("prepare_ok:{}", task.cpv));
            Ok(Some(prepared))
        })
    }

    fn commit_prepared_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
        prepared: PreparedBinpkg,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let conc = self.active_commit.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active_commit.fetch_max(conc, Ordering::SeqCst);
            assert_eq!(
                conc, 1,
                "commit_prepared_binpkg must be strictly serialized"
            );
            if let Some(cb) = &self.on_commit_start {
                cb(&task.cpv);
            }
            if !self.commit_delay.is_zero() {
                tokio::time::sleep(self.commit_delay).await;
            }
            assert!(prepared.staging_dir().is_dir());
            drop(prepared);
            self.committed_order.lock().unwrap().push(task.cpv.clone());
            self.trace.push(format!("commit_ok:{}", task.cpv));
            self.active_commit.fetch_sub(1, Ordering::SeqCst);
            Ok(MergeOutcome {
                elapsed_ms: 1,
                ..MergeOutcome::default()
            })
        })
    }

    fn merge_ebuild<'a>(
        &'a self,
        _staged: &'a StagedBuild,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async { Ok(MergeOutcome::default()) })
    }

    fn merge_binpkg<'a>(
        &'a self,
        task: &'a BinpkgMergeTask,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let conc = self.active_commit.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active_commit.fetch_max(conc, Ordering::SeqCst);
            assert_eq!(conc, 1, "merge_binpkg fallback must be strictly serialized");
            self.fallback_merged.lock().unwrap().push(task.cpv.clone());
            self.committed_order.lock().unwrap().push(task.cpv.clone());
            self.trace.push(format!("merge_fallback:{}", task.cpv));
            self.active_commit.fetch_sub(1, Ordering::SeqCst);
            Ok(MergeOutcome {
                elapsed_ms: 1,
                ..MergeOutcome::default()
            })
        })
    }

    fn unmerge<'a>(
        &'a self,
        cpv: &'a str,
        _reason: &'a str,
    ) -> BoxFuture<'a, Result<MergeOutcome, ExecError>> {
        Box::pin(async move {
            let conc = self.active_commit.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_active_commit.fetch_max(conc, Ordering::SeqCst);
            assert_eq!(conc, 1, "unmerge must be strictly serialized");
            self.trace.push(format!("unmerge:{cpv}"));
            self.active_commit.fetch_sub(1, Ordering::SeqCst);
            Ok(MergeOutcome {
                elapsed_ms: 1,
                ..MergeOutcome::default()
            })
        })
    }

    fn finalize_wave<'a>(
        &'a self,
        _merged: &'a [MergedSummary],
        _deselect: &'a [String],
    ) -> BoxFuture<'a, Result<FinalizeOutcome, ExecError>> {
        Box::pin(async { Ok(FinalizeOutcome::default()) })
    }
}
