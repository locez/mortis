//! Shared synthetic Portage ecosystem fixture builder for `mortis-solver` tests.

#![allow(dead_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_plan::{Digests, ResolvePlan, ResolveRequest};
use mortis_pms::{Cpv, parse_iuse, parse_keywords};
use mortis_solver::SolverData;
use mortis_store::cache::{RepoIndex, RepoPkg};
use mortis_store::config::{ConfiguredSet, PortageConfig, ProfileNode, RepoConfig};
use mortis_store::packages::{BinpkgEntry, BinpkgIndex};
use mortis_store::vdb::{VdbIndex, VdbPkg};

pub(crate) struct EcoBuilder {
    pub(crate) config: PortageConfig,
    pub(crate) repos: Vec<RepoPkg>,
    pub(crate) vdb: Vec<VdbPkg>,
    pub(crate) binpkgs: Vec<BinpkgEntry>,
}

impl EcoBuilder {
    pub(crate) fn new() -> Self {
        let mut vars = BTreeMap::new();
        vars.insert("ARCH".into(), "amd64".into());
        vars.insert("ACCEPT_KEYWORDS".into(), "amd64".into());
        vars.insert("ACCEPT_LICENSE".into(), "* -@EULA".into());
        vars.insert("IUSE_IMPLICIT".into(), "abi_x86_64 prefix".into());
        vars.insert("USE_EXPAND_IMPLICIT".into(), "ARCH KERNEL ELIBC".into());
        vars.insert("USE_EXPAND_UNPREFIXED".into(), "ARCH".into());
        vars.insert("USE_EXPAND".into(), "KERNEL ELIBC".into());
        vars.insert("USE_EXPAND_VALUES_ARCH".into(), "amd64 arm64".into());
        vars.insert("USE_EXPAND_VALUES_KERNEL".into(), "linux".into());
        vars.insert("USE_EXPAND_VALUES_ELIBC".into(), "glibc".into());

        let mut profile = ProfileNode {
            eapi: "8".into(),
            repo: Some("gentoo".into()),
            ..Default::default()
        };
        profile.make_defaults.insert("ARCH".into(), "amd64".into());
        profile
            .make_defaults
            .insert("KERNEL".into(), "linux".into());
        profile.make_defaults.insert("ELIBC".into(), "glibc".into());
        profile.make_defaults.insert("USE".into(), "amd64".into());

        let mut license_groups = BTreeMap::new();
        license_groups.insert("EULA".into(), vec!["Proprietary-EULA".into()]);

        let config = PortageConfig {
            main_repo: "gentoo".into(),
            repos: vec![RepoConfig {
                name: "gentoo".into(),
                location: PathBuf::from("/nonexistent/repo/gentoo"),
                priority: -1000,
                masters: Vec::new(),
                auto_sync: true,
                profile_formats: Vec::new(),
                profile_eapi_when_unspecified: None,
                ..RepoConfig::default()
            }],
            vars,
            profiles: vec![profile],
            license_groups,
            distdir: PathBuf::from("/nonexistent/distfiles"),
            pkgdir: PathBuf::from("/nonexistent/binpkgs"),
            ..Default::default()
        };

        Self {
            config,
            repos: Vec::new(),
            vdb: Vec::new(),
            binpkgs: Vec::new(),
        }
    }

    pub(crate) fn add_repo_cfg(
        &mut self,
        name: &str,
        location: PathBuf,
        priority: i32,
    ) -> &mut Self {
        if let Some(existing) = self.config.repos.iter_mut().find(|r| r.name == name) {
            existing.location = location;
            existing.priority = priority;
        } else {
            self.config.repos.push(RepoConfig {
                name: name.into(),
                location,
                priority,
                masters: vec!["gentoo".into()],
                auto_sync: false,
                profile_formats: Vec::new(),
                profile_eapi_when_unspecified: None,
                ..RepoConfig::default()
            });
        }
        self
    }

    pub(crate) fn repo(&mut self, cpv_str: &str) -> PkgMut<'_> {
        let cpv: Cpv = cpv_str.parse().unwrap();
        let pkg = RepoPkg {
            cpn: cpv.cpn(),
            cpv,
            repo: "gentoo".into(),
            eapi: "8".into(),
            slot: "0".parse().unwrap(),
            keywords: parse_keywords("amd64").unwrap(),
            iuse: Vec::new(),
            depend: String::new(),
            rdepend: String::new(),
            bdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            src_uri: String::new(),
            license: "MIT".into(),
            required_use: String::new(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
            description: String::new(),
            homepage: String::new(),
            ebuild_md5: None,
        };
        self.repos.push(pkg);
        PkgMut(self.repos.last_mut().unwrap())
    }

    pub(crate) fn vdb(&mut self, cpv_str: &str) -> VdbMut<'_> {
        let cpv: Cpv = cpv_str.parse().unwrap();
        let mut use_enabled = BTreeSet::new();
        use_enabled.insert("amd64".into());
        use_enabled.insert("kernel_linux".into());
        use_enabled.insert("elibc_glibc".into());
        let pkg = VdbPkg {
            cpn: cpv.cpn(),
            cpv,
            slot: "0".parse().unwrap(),
            eapi: "8".into(),
            repo: "gentoo".into(),
            depend: String::new(),
            rdepend: String::new(),
            bdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            license: "MIT".into(),
            keywords: parse_keywords("amd64").unwrap(),
            use_enabled,
            iuse: Vec::new(),
            iuse_effective: None,
            chost: String::new(),
            provides: String::new(),
            requires: String::new(),
            counter: 1,
            build_time: 1_700_000_000,
            build_id: None,
            binpkg_md5: None,
            size: 1024,
            defined_phases: Vec::new(),
            restrict: String::new(),
            properties: String::new(),
            description: String::new(),
            homepage: String::new(),
        };
        self.vdb.push(pkg);
        VdbMut(self.vdb.last_mut().unwrap())
    }

    pub(crate) fn binpkg(&mut self, cpv_str: &str, build_id: u64) -> BinpkgMut<'_> {
        let cpv: Cpv = cpv_str.parse().unwrap();
        let mut use_enabled = BTreeSet::new();
        use_enabled.insert("amd64".into());
        use_enabled.insert("kernel_linux".into());
        use_enabled.insert("elibc_glibc".into());
        let mut digests = Digests::new();
        digests.insert("SHA1".into(), "deadbeef".into());
        let rel = format!("{}/{}-{build_id}.gpkg.tar", cpv.cp(), cpv.pf());
        let pkg = BinpkgEntry {
            cpn: cpv.cpn(),
            cpv,
            slot: "0".parse().unwrap(),
            build_id: Some(build_id),
            build_time: 1_700_000_000 + build_id,
            mtime: Some(1_765_000_000 + build_id as i64),
            size: Some(4096),
            digests,
            path: PathBuf::from(rel),
            base_uri: None,
            cross_origin_uri: false,
            binhost: None,
            is_remote: false,
            verify_signature: None,
            repo: "gentoo".into(),
            eapi: "8".into(),
            keywords: parse_keywords("amd64").unwrap(),
            iuse: Vec::new(),
            iuse_effective: None,
            use_enabled,
            rdepend: String::new(),
            idepend: String::new(),
            pdepend: String::new(),
            depend: String::new(),
            bdepend: String::new(),
            license: "MIT".into(),
            restrict: String::new(),
            properties: String::new(),
            defined_phases: Vec::new(),
            chost: None,
        };
        self.binpkgs.push(pkg);
        BinpkgMut(self.binpkgs.last_mut().unwrap())
    }

    pub(crate) fn world(&mut self, atoms: &[&str]) -> &mut Self {
        self.config
            .sets
            .selected
            .extend(atoms.iter().map(|s| (*s).to_owned()));
        self
    }

    pub(crate) fn make_use(&mut self, use_str: &str) -> &mut Self {
        self.config
            .make_conf
            .insert("USE".into(), use_str.to_owned());
        self
    }

    pub(crate) fn build(self) -> SolverData {
        SolverData {
            config: self.config,
            repos: RepoIndex::from_packages(self.repos),
            vdb: VdbIndex::from_packages(self.vdb),
            binpkgs: BinpkgIndex::from_packages(self.binpkgs),
        }
    }
}

pub(crate) struct PkgMut<'a>(pub(crate) &'a mut RepoPkg);
impl PkgMut<'_> {
    pub(crate) fn eapi(&mut self, e: &str) -> &mut Self {
        self.0.eapi = e.into();
        self
    }
    pub(crate) fn slot(&mut self, s: &str) -> &mut Self {
        self.0.slot = s.parse().unwrap();
        self
    }
    pub(crate) fn repo_name(&mut self, r: &str) -> &mut Self {
        self.0.repo = r.into();
        self
    }
    pub(crate) fn keywords(&mut self, kw: &str) -> &mut Self {
        self.0.keywords = parse_keywords(kw).unwrap();
        self
    }
    pub(crate) fn iuse(&mut self, s: &str) -> &mut Self {
        self.0.iuse = parse_iuse(s).unwrap();
        self
    }
    pub(crate) fn rdepend(&mut self, s: &str) -> &mut Self {
        self.0.rdepend = s.into();
        self
    }
    pub(crate) fn depend(&mut self, s: &str) -> &mut Self {
        self.0.depend = s.into();
        self
    }
    pub(crate) fn bdepend(&mut self, s: &str) -> &mut Self {
        self.0.bdepend = s.into();
        self
    }
    pub(crate) fn idepend(&mut self, s: &str) -> &mut Self {
        self.0.idepend = s.into();
        self
    }
    pub(crate) fn pdepend(&mut self, s: &str) -> &mut Self {
        self.0.pdepend = s.into();
        self
    }
    pub(crate) fn required_use(&mut self, s: &str) -> &mut Self {
        self.0.required_use = s.into();
        self
    }
    pub(crate) fn license(&mut self, s: &str) -> &mut Self {
        self.0.license = s.into();
        self
    }
    pub(crate) fn src_uri(&mut self, s: &str) -> &mut Self {
        self.0.src_uri = s.into();
        self
    }
    pub(crate) fn restrict(&mut self, s: &str) -> &mut Self {
        self.0.restrict = s.into();
        self
    }
    pub(crate) fn properties(&mut self, s: &str) -> &mut Self {
        self.0.properties = s.into();
        self
    }
    pub(crate) fn defined_phases(&mut self, phases: &[&str]) -> &mut Self {
        self.0.defined_phases = phases.iter().map(|s| (*s).to_owned()).collect();
        self
    }
    pub(crate) fn description(&mut self, s: &str) -> &mut Self {
        self.0.description = s.into();
        self
    }
}

pub(crate) struct VdbMut<'a>(pub(crate) &'a mut VdbPkg);
impl VdbMut<'_> {
    pub(crate) fn eapi(&mut self, e: &str) -> &mut Self {
        self.0.eapi = e.into();
        self
    }
    pub(crate) fn slot(&mut self, s: &str) -> &mut Self {
        self.0.slot = s.parse().unwrap();
        self
    }
    pub(crate) fn repo_name(&mut self, r: &str) -> &mut Self {
        self.0.repo = r.into();
        self
    }
    pub(crate) fn iuse(&mut self, s: &str) -> &mut Self {
        self.0.iuse = parse_iuse(s).unwrap();
        self
    }
    pub(crate) fn iuse_effective(&mut self, flags: &[&str]) -> &mut Self {
        self.0.iuse_effective = Some(flags.iter().map(|s| (*s).to_owned()).collect());
        self
    }
    pub(crate) fn use_flags(&mut self, flags: &[&str]) -> &mut Self {
        for f in flags {
            self.0.use_enabled.insert((*f).to_owned());
        }
        self
    }
    pub(crate) fn rdepend(&mut self, s: &str) -> &mut Self {
        self.0.rdepend = s.into();
        self
    }
    pub(crate) fn depend(&mut self, s: &str) -> &mut Self {
        self.0.depend = s.into();
        self
    }
    pub(crate) fn bdepend(&mut self, s: &str) -> &mut Self {
        self.0.bdepend = s.into();
        self
    }
    pub(crate) fn idepend(&mut self, s: &str) -> &mut Self {
        self.0.idepend = s.into();
        self
    }
    pub(crate) fn pdepend(&mut self, s: &str) -> &mut Self {
        self.0.pdepend = s.into();
        self
    }
    pub(crate) fn defined_phases(&mut self, phases: &[&str]) -> &mut Self {
        self.0.defined_phases = phases.iter().map(|s| (*s).to_owned()).collect();
        self
    }
    pub(crate) fn size(&mut self, bytes: u64) -> &mut Self {
        self.0.size = bytes;
        self
    }
    pub(crate) fn description(&mut self, s: &str) -> &mut Self {
        self.0.description = s.into();
        self
    }
    pub(crate) fn properties(&mut self, s: &str) -> &mut Self {
        self.0.properties = s.into();
        self
    }
    pub(crate) fn restrict(&mut self, s: &str) -> &mut Self {
        self.0.restrict = s.into();
        self
    }
    pub(crate) fn build_time(&mut self, ts: u64) -> &mut Self {
        self.0.build_time = ts;
        self
    }
    pub(crate) fn license(&mut self, s: &str) -> &mut Self {
        self.0.license = s.into();
        self
    }
}

pub(crate) struct BinpkgMut<'a>(pub(crate) &'a mut BinpkgEntry);
impl BinpkgMut<'_> {
    pub(crate) fn slot(&mut self, s: &str) -> &mut Self {
        self.0.slot = s.parse().unwrap();
        self
    }
    pub(crate) fn keywords(&mut self, kw: &str) -> &mut Self {
        self.0.keywords = parse_keywords(kw).unwrap();
        self
    }
    pub(crate) fn chost(&mut self, s: &str) -> &mut Self {
        self.0.chost = Some(s.into());
        self
    }
    pub(crate) fn iuse(&mut self, s: &str) -> &mut Self {
        self.0.iuse = parse_iuse(s).unwrap();
        self
    }
    pub(crate) fn use_flags(&mut self, flags: &[&str]) -> &mut Self {
        for f in flags {
            self.0.use_enabled.insert((*f).to_owned());
        }
        self
    }
    pub(crate) fn rdepend(&mut self, s: &str) -> &mut Self {
        self.0.rdepend = s.into();
        self
    }
    pub(crate) fn idepend(&mut self, s: &str) -> &mut Self {
        self.0.idepend = s.into();
        self
    }
    pub(crate) fn depend(&mut self, s: &str) -> &mut Self {
        self.0.depend = s.into();
        self
    }
    pub(crate) fn bdepend(&mut self, s: &str) -> &mut Self {
        self.0.bdepend = s.into();
        self
    }
    pub(crate) fn defined_phases(&mut self, phases: &[&str]) -> &mut Self {
        self.0.defined_phases = phases.iter().map(|s| (*s).to_owned()).collect();
        self
    }
    pub(crate) fn build_time(&mut self, ts: u64) -> &mut Self {
        self.0.build_time = ts;
        self
    }
    pub(crate) fn repo_name(&mut self, r: &str) -> &mut Self {
        self.0.repo = r.into();
        self
    }
    pub(crate) fn size(&mut self, bytes: Option<u64>) -> &mut Self {
        self.0.size = bytes;
        self
    }
    pub(crate) fn properties(&mut self, s: &str) -> &mut Self {
        self.0.properties = s.into();
        self
    }
    pub(crate) fn restrict(&mut self, s: &str) -> &mut Self {
        self.0.restrict = s.into();
        self
    }
    pub(crate) fn remote(
        &mut self,
        binhost: &str,
        base_uri: &str,
        verify_sig: Option<bool>,
    ) -> &mut Self {
        self.0.is_remote = true;
        self.0.binhost = Some(binhost.into());
        self.0.base_uri = Some(base_uri.into());
        self.0.verify_signature = verify_sig;
        self
    }
}

pub(crate) fn req(targets: &[&str]) -> ResolveRequest {
    ResolveRequest {
        targets: targets.iter().map(|s| (*s).to_owned()).collect(),
        ..Default::default()
    }
}

pub(crate) fn cpvs(plan: &ResolvePlan) -> Vec<&str> {
    plan.actions.iter().map(|a| a.cpv.as_str()).collect()
}

/// Builds a minimal valid x86_64 LE ELF64 `ET_DYN` shared library carrying
/// `PT_LOAD`, `PT_DYNAMIC`, `.dynstr`, and `DT_SONAME = soname`.
pub(crate) fn build_minimal_elf64_so(soname: &str) -> Vec<u8> {
    let mut strtab = vec![0u8];
    let soname_off = strtab.len() as u64;
    strtab.extend_from_slice(soname.as_bytes());
    strtab.push(0);

    let ehdr_sz: usize = 64;
    let phdr_sz: usize = 56;
    let phnum: usize = 2;
    let dyn_off = ehdr_sz + phnum * phdr_sz;
    let dyn_entries: [(u64, u64); 4] = [
        (14, soname_off), // DT_SONAME
        (5, 0),           // DT_STRTAB (patched below)
        (10, strtab.len() as u64),
        (0, 0), // DT_NULL
    ];
    let dyn_sz = dyn_entries.len() * 16;
    let str_off = dyn_off + dyn_sz;
    let total_sz = str_off + strtab.len();

    let mut buf = vec![0u8; total_sz];
    buf[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
    buf[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    buf[32..40].copy_from_slice(&(ehdr_sz as u64).to_le_bytes()); // e_phoff
    buf[52..54].copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
    buf[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
    buf[56..58].copy_from_slice(&(phnum as u16).to_le_bytes());

    // PT_LOAD covering entire file at vaddr 0
    let p0 = ehdr_sz;
    buf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[p0 + 32..p0 + 40].copy_from_slice(&(total_sz as u64).to_le_bytes());
    buf[p0 + 40..p0 + 48].copy_from_slice(&(total_sz as u64).to_le_bytes());

    // PT_DYNAMIC
    let p1 = ehdr_sz + phdr_sz;
    buf[p1..p1 + 4].copy_from_slice(&2u32.to_le_bytes());
    buf[p1 + 8..p1 + 16].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 16..p1 + 24].copy_from_slice(&(dyn_off as u64).to_le_bytes());
    buf[p1 + 32..p1 + 40].copy_from_slice(&(dyn_sz as u64).to_le_bytes());
    buf[p1 + 40..p1 + 48].copy_from_slice(&(dyn_sz as u64).to_le_bytes());

    for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
        let v = if tag == 5 { str_off as u64 } else { val };
        let o = dyn_off + i * 16;
        buf[o..o + 8].copy_from_slice(&tag.to_le_bytes());
        buf[o + 8..o + 16].copy_from_slice(&v.to_le_bytes());
    }
    buf[str_off..str_off + strtab.len()].copy_from_slice(&strtab);
    buf
}

pub(crate) struct TempFsRoot(pub(crate) PathBuf);

impl TempFsRoot {
    pub(crate) fn new(label: &str) -> Self {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "mortis-solver-{label}-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }

    pub(crate) fn write(&self, rel: &str, body: &str) {
        let path = self.0.join(rel.trim_start_matches('/'));
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, body).unwrap();
    }
}

impl Drop for TempFsRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn configured_set(class: &str, pairs: &[(&str, &str)]) -> ConfiguredSet {
    ConfiguredSet {
        class: class.to_owned(),
        fields: pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect(),
    }
}

pub(crate) fn write_file(path: &Path, body: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, body).unwrap();
}

pub(crate) fn write_vdb_pkg(root: &Path, cat: &str, pf: &str, slot: &str, rdepend: &str) {
    let dir = root.join("var/db/pkg").join(cat).join(pf);
    write_file(&dir.join("EAPI"), "8\n");
    write_file(&dir.join("SLOT"), &format!("{slot}\n"));
    write_file(&dir.join("KEYWORDS"), "amd64\n");
    write_file(&dir.join("LICENSE"), "MIT\n");
    write_file(&dir.join("USE"), "amd64 kernel_linux elibc_glibc\n");
    write_file(&dir.join("IUSE"), "\n");
    write_file(&dir.join("repository"), "gentoo\n");
    if !rdepend.is_empty() {
        write_file(&dir.join("RDEPEND"), &format!("{rdepend}\n"));
    }
}

/// Initializes a minimal on-disk Portage `config_root` + `repo_dir` (`::gentoo`)
/// with a valid EAPI 8 profile and `repos.conf`.
pub(crate) fn setup_minimal_portage_root(cfg_root: &Path, repo_dir: &Path) {
    let prof_dir = repo_dir.join("profiles/default/linux/amd64/23.0");
    write_file(&prof_dir.join("eapi"), "8\n");
    write_file(
        &prof_dir.join("make.defaults"),
        "ARCH=\"amd64\"\nACCEPT_KEYWORDS=\"amd64\"\nACCEPT_LICENSE=\"*\"\nUSE=\"amd64\"\n",
    );
    write_file(&repo_dir.join("profiles/repo_name"), "gentoo\n");
    write_file(&repo_dir.join("metadata/layout.conf"), "masters =\n");

    let etc_portage = cfg_root.join("etc/portage");
    fs::create_dir_all(&etc_portage).unwrap();
    std::os::unix::fs::symlink(&prof_dir, etc_portage.join("make.profile")).unwrap();
    write_file(
        &etc_portage.join("repos.conf"),
        &format!(
            "[DEFAULT]\nmain-repo = gentoo\n[gentoo]\nlocation = {}\n",
            repo_dir.display()
        ),
    );
}
