//! Black-box CLI integration tests for `mortis --resume [--skipfirst]` and
//! live `mtimedb` persistence (`weave`/`upgrade` pre-exec save, live per-merge
//! `mark_merged`, `--keep-going`, failed-first promotion, `@world` `favorites`,
//! `-1` oneshot, `resume_backup` fallback, `--skipfirst` transitive cascade,
//! and Portage 3.0.83 `mtimedb` compatibility).

mod common;

use std::fs;
use std::path::{Path, PathBuf};

use mortis_exec::mtimedb::MtimeDb;
use mortis_store::digest::HashAlgo;
use serde_json::{Value, json};

use common::{CliFixture, parse_single_json};

const TAR_BLOCK: usize = 512;
const USTAR_MAGIC: &[u8; 8] = b"ustar\x0000";

#[derive(Default)]
struct TarBuilder(Vec<u8>);

impl TarBuilder {
    fn raw(&mut self, name: &str, typeflag: u8, mode: u32, data: &[u8]) {
        let mut hdr = [0u8; TAR_BLOCK];
        let nb = name.as_bytes();
        hdr[..nb.len().min(100)].copy_from_slice(&nb[..nb.len().min(100)]);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(format!("{:011o}\0", 1_700_000_000u64).as_bytes());
        hdr[148..156].fill(b' ');
        hdr[156] = typeflag;
        hdr[257..265].copy_from_slice(USTAR_MAGIC);
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        self.0.extend_from_slice(&hdr);
        self.0.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        self.0.resize(self.0.len() + pad, 0);
    }

    fn file(&mut self, name: &str, mode: u32, data: &[u8]) {
        self.raw(name, b'0', mode, data);
    }

    fn dir(&mut self, name: &str, mode: u32) {
        self.raw(name, b'5', mode, b"");
    }

    fn finish(mut self) -> Vec<u8> {
        self.0.extend_from_slice(&[0u8; TAR_BLOCK * 2]);
        self.0
    }
}

struct BinpkgSpec<'a> {
    cat: &'a str,
    pf: &'a str,
    rdepend: &'a str,
    iuse: &'a str,
    use_enabled: &'a str,
    corrupt: bool,
}

struct ResumeFixture {
    fx: CliFixture,
    pkgdir: PathBuf,
    stanzas: Vec<String>,
}

impl ResumeFixture {
    fn new(tag: &str) -> Self {
        let fx = CliFixture::with_portage("resume", tag);
        let pkgdir = fx.dir.join("pkgdir");
        let distdir = fx.dir.join("distfiles");
        let tmpdir = fx.dir.join("tmp");
        let portage_cfg = fx.dir.join("usr/share/portage/config");
        for d in [
            &pkgdir,
            &distdir,
            &tmpdir,
            &fx.dir.join("var/cache/edb"),
            &portage_cfg,
        ] {
            fs::create_dir_all(d).unwrap();
        }
        // Shadow host `/usr/share/portage/config/make.globals` so Gentoo hosts
        // match non-Gentoo CI isolation.
        fs::write(portage_cfg.join("make.globals"), "").unwrap();
        fs::write(
            fx.dir.join("etc/portage/make.conf"),
            format!(
                "ACCEPT_KEYWORDS=\"amd64\"\n\
                 ACCEPT_LICENSE=\"@FREE\"\n\
                 PKGDIR=\"{}\"\n\
                 DISTDIR=\"{}\"\n\
                 PORTAGE_TMPDIR=\"{}\"\n\
                 FEATURES=\"binpkg-docompress binpkg-dostrip pkgdir-index-trusted -binpkg-request-signature binpkg-ignore-signature\"\n",
                pkgdir.display(),
                distdir.display(),
                tmpdir.display(),
            ),
        )
        .unwrap();
        Self {
            fx,
            pkgdir,
            stanzas: Vec::new(),
        }
    }

    fn eroot_str(&self) -> String {
        MtimeDb::normalize_root_str(&self.fx.dir)
    }

    fn mtimedb_path(&self) -> PathBuf {
        MtimeDb::path_for(&self.fx.dir)
    }

    fn read_mtimedb(&self) -> Option<Value> {
        let text = fs::read_to_string(self.mtimedb_path()).ok()?;
        Some(serde_json::from_str(&text).expect("valid mtimedb JSON"))
    }

    fn write_mtimedb(&self, val: &Value) {
        let p = self.mtimedb_path();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, serde_json::to_string_pretty(val).unwrap()).unwrap();
    }

    fn read_world(&self) -> Vec<String> {
        fs::read_to_string(self.fx.dir.join("var/lib/portage/world"))
            .unwrap_or_default()
            .lines()
            .map(|l| l.trim().to_owned())
            .filter(|l| !l.is_empty())
            .collect()
    }

    fn has_vdb(&self, cat: &str, pf: &str) -> bool {
        self.fx.dir.join("var/db/pkg").join(cat).join(pf).is_dir()
    }

    fn add_vdb(&self, cat: &str, pf: &str, rdepend: &str) {
        let dir = self.fx.dir.join("var/db/pkg").join(cat).join(pf);
        fs::create_dir_all(&dir).unwrap();
        for (k, v) in [
            ("CATEGORY", cat),
            ("PF", pf),
            ("SLOT", "0"),
            ("EAPI", "8"),
            ("DEFINED_PHASES", "-"),
            ("KEYWORDS", "amd64"),
            ("LICENSE", "MIT"),
            ("RDEPEND", rdepend),
            ("CONTENTS", ""),
            ("repository", "test"),
            ("COUNTER", "1"),
        ] {
            fs::write(dir.join(k), format!("{v}\n")).unwrap();
        }
    }

    /// Writes a `.gpkg.tar` (valid or intentionally corrupt) plus a matching
    /// repo md5-cache entry and updates `$PKGDIR/Packages`.
    fn add_binpkg(&mut self, spec: BinpkgSpec<'_>) {
        self.add_binpkg_with_build_id(spec, 1);
    }

    /// Writes a `.gpkg.tar` with an explicit `BUILD_ID` (allowing multi-instance
    /// binpkgs for the same CPV) and returns the written archive byte length.
    fn add_binpkg_with_build_id(&mut self, spec: BinpkgSpec<'_>, build_id: u64) -> usize {
        self.fx
            .add_pkg(spec.cat, spec.pf, "amd64", "MIT", spec.iuse, spec.rdepend);
        let cpv = format!("{}/{}", spec.cat, spec.pf);
        let pn = spec.pf.rsplit_once('-').map_or(spec.pf, |(p, _)| p);
        let rel = format!("{}/{}/{}-{build_id}.gpkg.tar", spec.cat, pn, spec.pf);
        let dest = self.pkgdir.join(&rel);
        fs::create_dir_all(dest.parent().unwrap()).unwrap();

        let bytes = if spec.corrupt {
            format!("not-a-valid-gpkg-archive-build-{build_id}").into_bytes()
        } else {
            build_uncompressed_gpkg(
                spec.cat,
                spec.pf,
                pn,
                spec.rdepend,
                spec.iuse,
                spec.use_enabled,
                build_id,
            )
        };
        fs::write(&dest, &bytes).unwrap();
        let size = bytes.len();
        let md5 = HashAlgo::Md5.hex_digest(&bytes);
        let sha1 = HashAlgo::Sha1.hex_digest(&bytes);

        let mut stanza = format!(
            "CPV: {cpv}\n\
             BUILD_ID: {build_id}\n\
             BUILD_TIME: 1700000000\n\
             EAPI: 8\n\
             KEYWORDS: amd64\n\
             LICENSE: MIT\n\
             SLOT: 0\n\
             REPO: test\n\
             DEFINED_PHASES: -\n\
             IUSE: {}\n\
             USE: {}\n\
             PATH: {rel}\n\
             SIZE: {size}\n\
             MD5: {md5}\n\
             SHA1: {sha1}\n\
             MTIME: 1700000000",
            spec.iuse, spec.use_enabled
        );
        if !spec.rdepend.is_empty() {
            stanza.push_str(&format!("\nRDEPEND: {}", spec.rdepend));
        }

        // Replace existing stanza for the same (CPV, BUILD_ID) if repairing a corrupt gpkg.
        let prefix = format!("CPV: {cpv}\nBUILD_ID: {build_id}\n");
        if let Some(existing) = self.stanzas.iter_mut().find(|s| s.starts_with(&prefix)) {
            *existing = stanza;
        } else {
            self.stanzas.push(stanza);
        }
        self.flush_packages_index();
        size
    }

    fn flush_packages_index(&self) {
        let content = format!(
            "VERSION: 0\nTIMESTAMP: 1700000000\nPACKAGES: {}\n\n{}\n",
            self.stanzas.len(),
            self.stanzas.join("\n\n")
        );
        fs::write(self.pkgdir.join("Packages"), content).unwrap();
    }

    fn run_weave(&self, rest: &[&str]) -> std::process::Output {
        self.fx.run_rooted("weave", rest, &[])
    }

    fn run_top(&self, rest: &[&str]) -> std::process::Output {
        let root = self.fx.root_str();
        let mut argv = vec!["--config-root", root, "--root", root];
        argv.extend_from_slice(rest);
        self.fx.run(&argv, &[])
    }
}

fn build_uncompressed_gpkg(
    cat: &str,
    pf: &str,
    pn: &str,
    rdepend: &str,
    iuse: &str,
    use_enabled: &str,
    build_id: u64,
) -> Vec<u8> {
    let payload = format!("#!/bin/sh\necho {pf}\n").into_bytes();
    let mut img = TarBuilder::default();
    img.dir("image", 0o755);
    img.dir("image/usr", 0o755);
    img.dir("image/usr/bin", 0o755);
    img.file(&format!("image/usr/bin/{pn}"), 0o755, &payload);
    let img_bytes = img.finish();

    let mut meta = TarBuilder::default();
    meta.dir("metadata", 0o755);
    let build_id_str = build_id.to_string();
    for (k, v) in [
        ("CATEGORY", cat),
        ("PF", pf),
        ("SLOT", "0"),
        ("EAPI", "8"),
        ("KEYWORDS", "amd64"),
        ("LICENSE", "MIT"),
        ("DEFINED_PHASES", "-"),
        ("BUILD_ID", build_id_str.as_str()),
        ("BUILD_TIME", "1700000000"),
        ("SIZE", &payload.len().to_string()),
        ("repository", "test"),
        ("IUSE", iuse),
        ("USE", use_enabled),
        ("RDEPEND", rdepend),
    ] {
        meta.file(&format!("metadata/{k}"), 0o644, format!("{v}\n").as_bytes());
    }
    meta.file(
        &format!("metadata/{pf}.ebuild"),
        0o644,
        b"EAPI=8\nSLOT=\"0\"\nKEYWORDS=\"amd64\"\n",
    );
    let meta_bytes = meta.finish();

    let members: [(&str, &[u8]); 3] = [
        ("gpkg-1", b""),
        ("metadata.tar", &meta_bytes),
        ("image.tar", &img_bytes),
    ];
    let mut manifest = String::new();
    for (name, bytes) in members {
        manifest.push_str(&format!(
            "DATA {name} {} BLAKE2B {} SHA512 {}\n",
            bytes.len(),
            HashAlgo::Blake2b.hex_digest(bytes),
            HashAlgo::Sha512.hex_digest(bytes),
        ));
    }

    let prefix = format!("{pf}-{build_id}");
    let mut outer = TarBuilder::default();
    for (name, bytes) in members {
        outer.file(&format!("{prefix}/{name}"), 0o644, bytes);
    }
    outer.file(&format!("{prefix}/Manifest"), 0o644, manifest.as_bytes());
    outer.finish()
}

fn assert_file_unchanged(path: &Path, before: Option<Vec<u8>>) {
    let after = fs::read(path).ok();
    assert_eq!(after, before, "mtimedb unexpectedly mutated");
}

#[test]
fn pretend_dry_run_and_empty_plan_never_touch_mtimedb_and_empty_resume_exits_zero() {
    let mut rf = ResumeFixture::new("readonly");
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "ok-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });

    // Empty / missing mtimedb: human prints "Nothing to resume.", JSON emits valid empty doc.
    let empty_human = rf.run_top(&["--resume"]);
    assert_eq!(empty_human.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&empty_human.stdout).contains("Nothing to resume."),
        "{}",
        String::from_utf8_lossy(&empty_human.stdout)
    );
    assert!(!rf.mtimedb_path().exists());

    let empty_pretend_json = rf.run_top(&["--resume", "-p", "--json"]);
    assert_eq!(empty_pretend_json.status.code(), Some(0));
    let plan_doc = parse_single_json(&empty_pretend_json.stdout);
    assert_eq!(plan_doc["status"], "resolved");
    assert_eq!(plan_doc["actions"], json!([]));

    let empty_live_json = rf.run_top(&["--resume", "--json"]);
    assert_eq!(empty_live_json.status.code(), Some(0));
    let rep_doc = parse_single_json(&empty_live_json.stdout);
    assert_eq!(rep_doc["items"], json!([]));

    // `--pretend` and `--dry-run` MUST NEVER create or mutate mtimedb.
    assert_eq!(
        rf.run_weave(&["-p", "-K", "app-misc/ok"]).status.code(),
        Some(0)
    );
    assert!(!rf.mtimedb_path().exists());
    assert_eq!(
        rf.run_weave(&["--dry-run", "-K", "app-misc/ok"])
            .status
            .code(),
        Some(0)
    );
    assert!(!rf.mtimedb_path().exists());

    // Empty merge plan (already installed with `-u`) MUST NOT touch existing mtimedb.
    rf.add_vdb("app-misc", "ok-1.0", "");
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {"/usr/lib64": 123},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83"
    }));
    let before = fs::read(rf.mtimedb_path()).ok();
    assert_eq!(
        rf.run_weave(&["-u", "-K", "app-misc/ok"]).status.code(),
        Some(0)
    );
    assert_file_unchanged(&rf.mtimedb_path(), before);
}

#[test]
fn keep_going_live_mark_merged_failed_first_pretend_tree_and_resume_completion() {
    let mut rf = ResumeFixture::new("keepgoing");
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "broken-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: true,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "dep-1.0",
        rdepend: "dev-libs/broken",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "indep-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });

    // Seed an existing multi-entry Portage mtimedb (`len > 1`, matching
    // `_emerge/actions.py:902`) so rotation into `resume_backup` and metadata
    // preservation are verified end-to-end.
    let eroot = rf.eroot_str();
    rf.write_mtimedb(&json!({
        "info": {"/usr/share/info": 111},
        "ldpath": {"/usr/lib64": 222},
        "starttime": 333,
        "updates": {"/var/db/repos/gentoo/profiles/updates/1Q-2026": 444},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/prior", "app-misc/prior-two"],
            "mergelist": [
                ["ebuild", eroot, "app-misc/prior-1.0", "merge"],
                ["ebuild", eroot, "app-misc/prior-two-1.0", "merge"]
            ],
            "myopts": {"--update": true}
        }
    }));

    // Live weave with `--keep-going`: `indep-1.0` merges and is removed live,
    // `broken-1.0` fails (promoted to index 0), and `dep-1.0` is skipped.
    let fail = rf.run_weave(&["-K", "--keep-going", "app-misc/dep", "app-misc/indep"]);
    assert_eq!(
        fail.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&fail.stdout),
        String::from_utf8_lossy(&fail.stderr)
    );
    assert!(rf.has_vdb("app-misc", "indep-1.0"));
    assert!(!rf.has_vdb("dev-libs", "broken-1.0"));
    assert!(!rf.has_vdb("app-misc", "dep-1.0"));

    let db = rf.read_mtimedb().expect("mtimedb written");
    assert_eq!(db["ldpath"]["/usr/lib64"], json!(222));
    assert_eq!(
        db["updates"]["/var/db/repos/gentoo/profiles/updates/1Q-2026"],
        json!(444)
    );
    assert_eq!(
        db["resume_backup"]["mergelist"][0][2],
        json!("app-misc/prior-1.0")
    );
    let remaining: Vec<&str> = db["resume"]["mergelist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e[2].as_str().unwrap())
        .collect();
    assert_eq!(remaining, vec!["dev-libs/broken-1.0", "app-misc/dep-1.0"]);
    assert_eq!(
        db["resume"]["favorites"],
        json!(["app-misc/dep", "app-misc/indep"])
    );
    assert_eq!(db["resume"]["myopts"]["--keep-going"], json!(true));
    assert_eq!(db["resume"]["myopts"]["--usepkgonly"], json!(true));
    assert!(db["resume"]["myopts"].get("--ask").is_none());

    // `mortis --resume -p`, `-pt`, `-p --json`, and `--dry-run` MUST NOT mutate mtimedb.
    let mtimedb_before = fs::read(rf.mtimedb_path()).ok();
    let p_tree = rf.run_top(&["--resume", "-pt", "--color=never"]);
    assert_eq!(
        p_tree.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&p_tree.stderr)
    );
    let tree_out = String::from_utf8_lossy(&p_tree.stdout);
    assert!(tree_out.contains("dev-libs/broken-1.0"), "{tree_out}");
    assert!(tree_out.contains("app-misc/dep-1.0"), "{tree_out}");
    assert!(
        tree_out.contains("└─") || tree_out.contains("├─"),
        "expected tree connectors in --resume -pt:\n{tree_out}"
    );
    assert_file_unchanged(&rf.mtimedb_path(), mtimedb_before.clone());

    let p_json = rf.run_top(&["--resume", "-p", "--json"]);
    assert_eq!(p_json.status.code(), Some(0));
    let plan = parse_single_json(&p_json.stdout);
    let cpvs: Vec<&str> = plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(cpvs, vec!["dev-libs/broken-1.0", "app-misc/dep-1.0"]);
    assert_file_unchanged(&rf.mtimedb_path(), mtimedb_before.clone());

    let dry = rf.run_top(&["--resume", "--dry-run"]);
    assert_eq!(dry.status.code(), Some(0));
    assert_file_unchanged(&rf.mtimedb_path(), mtimedb_before);

    // Repair `broken-1.0` and complete via live `mortis --resume`.
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "broken-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    let done = rf.run_top(&["--resume"]);
    assert_eq!(
        done.status.code(),
        Some(0),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&done.stdout),
        String::from_utf8_lossy(&done.stderr)
    );
    assert!(rf.has_vdb("dev-libs", "broken-1.0"));
    assert!(rf.has_vdb("app-misc", "dep-1.0"));

    // `@world` must record ONLY original favorites (`app-misc/dep`, `app-misc/indep`),
    // NEVER the dependency `dev-libs/broken` or internal `=cpv` resume atoms!
    let world = rf.read_world();
    assert!(world.contains(&"app-misc/dep".to_owned()), "{world:?}");
    assert!(world.contains(&"app-misc/indep".to_owned()), "{world:?}");
    assert!(
        !world.iter().any(|w| w.contains("broken")),
        "dependency or =cpv leaked into @world: {world:?}"
    );

    // `resume` cleared on completion, while `resume_backup` and Portage metadata survive.
    let final_db = rf.read_mtimedb().expect("mtimedb exists");
    assert!(final_db.get("resume").is_none());
    assert_eq!(
        final_db["resume_backup"]["mergelist"][0][2],
        json!("app-misc/prior-1.0")
    );
    assert_eq!(final_db["ldpath"]["/usr/lib64"], json!(222));
}

#[test]
fn resume_skipfirst_transitive_cascade_vdb_exemption_and_empty_completion() {
    let mut rf = ResumeFixture::new("skipfirst");
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "root-a-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: true,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "mid-b-1.0",
        rdepend: "dev-libs/root-a",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "top-c-1.0",
        rdepend: "dev-libs/mid-b",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "opt-use-1.0",
        rdepend: "extra? ( dev-libs/root-a )",
        iuse: "extra",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "indep-d-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });

    let eroot = rf.eroot_str();
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/top-c", "app-misc/opt-use", "app-misc/indep-d"],
            "mergelist": [
                ["binary", eroot, "dev-libs/root-a-1.0", "merge"],
                ["binary", eroot, "dev-libs/mid-b-1.0", "merge"],
                ["binary", eroot, "app-misc/top-c-1.0", "merge"],
                ["binary", eroot, "app-misc/opt-use-1.0", "merge"],
                ["binary", eroot, "app-misc/indep-d-1.0", "merge"]
            ],
            "myopts": {"--usepkgonly": true}
        }
    }));

    // 1. `--resume --skipfirst -p --json`: cascades root-a -> mid-b -> top-c,
    //    keeps opt-use (USE=extra disabled) and indep-d, keeps stdout single-doc JSON.
    let before = fs::read(rf.mtimedb_path()).ok();
    let skip_json = rf.run_top(&["--resume", "--skipfirst", "-p", "--json"]);
    assert_eq!(
        skip_json.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&skip_json.stderr)
    );
    let plan = parse_single_json(&skip_json.stdout);
    let kept: Vec<&str> = plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(kept, vec!["app-misc/indep-d-1.0", "app-misc/opt-use-1.0"]);
    let stderr = String::from_utf8_lossy(&skip_json.stderr);
    assert!(stderr.contains("dev-libs/root-a-1.0"), "{stderr}");
    assert!(stderr.contains("dev-libs/mid-b-1.0"), "{stderr}");
    assert!(stderr.contains("app-misc/top-c-1.0"), "{stderr}");
    assert_file_unchanged(&rf.mtimedb_path(), before);

    // 2. Live `--resume --skipfirst`: merges ONLY `opt-use` and `indep-d`, clears `resume`.
    let live_skip = rf.run_top(&["--resume", "--skipfirst"]);
    assert_eq!(
        live_skip.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&live_skip.stderr)
    );
    assert!(rf.has_vdb("app-misc", "opt-use-1.0"));
    assert!(rf.has_vdb("app-misc", "indep-d-1.0"));
    assert!(!rf.has_vdb("dev-libs", "root-a-1.0"));
    assert!(!rf.has_vdb("dev-libs", "mid-b-1.0"));
    assert!(!rf.has_vdb("app-misc", "top-c-1.0"));
    assert!(rf.read_mtimedb().unwrap().get("resume").is_none());

    // 3. Nothing left after `--skipfirst` (root-a -> mid-b -> top-c all skipped).
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/top-c"],
            "mergelist": [
                ["binary", eroot, "dev-libs/root-a-1.0", "merge"],
                ["binary", eroot, "dev-libs/mid-b-1.0", "merge"],
                ["binary", eroot, "app-misc/top-c-1.0", "merge"]
            ],
            "myopts": {"--usepkgonly": true}
        }
    }));
    let empty_skip = rf.run_top(&["--resume", "--skipfirst", "-p"]);
    assert_eq!(empty_skip.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&empty_skip.stdout)
            .contains("Nothing left to resume after skipping dev-libs/root-a-1.0."),
        "{}",
        String::from_utf8_lossy(&empty_skip.stdout)
    );
    let empty_skip_json = rf.run_top(&["--resume", "--skipfirst", "-p", "--json"]);
    assert_eq!(empty_skip_json.status.code(), Some(0));
    assert_eq!(
        parse_single_json(&empty_skip_json.stdout)["actions"],
        json!([])
    );

    // 4. When `root-a-1.0` IS already installed in VDB (e.g. `-e` rebuild),
    //    `--skipfirst` MUST NOT cascade-skip `mid-b-1.0` or `top-c-1.0`!
    rf.add_vdb("dev-libs", "root-a-1.0", "");
    let vdb_ok = rf.run_top(&["--resume", "--skipfirst", "-p", "--json"]);
    assert_eq!(
        vdb_ok.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&vdb_ok.stderr)
    );
    let vdb_doc = parse_single_json(&vdb_ok.stdout);
    let vdb_cpvs: Vec<&str> = vdb_doc["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(vdb_cpvs, vec!["dev-libs/mid-b-1.0", "app-misc/top-c-1.0"]);

    // 5. Fallback metadata cascade when skipped index 0 is missing from repos/binpkgs.
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/top-c", "app-misc/indep-d"],
            "mergelist": [
                ["binary", eroot, "dev-libs/vanished-1.0", "merge"],
                ["binary", eroot, "app-misc/dep-on-vanished-1.0", "merge"],
                ["binary", eroot, "app-misc/indep-d-1.0", "merge"]
            ],
            "myopts": {"--usepkgonly": true}
        }
    }));
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "dep-on-vanished-1.0",
        rdepend: "dev-libs/vanished",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    let fallback_skip = rf.run_top(&["--resume", "--skipfirst", "-p", "--json"]);
    assert_eq!(
        fallback_skip.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&fallback_skip.stderr)
    );
    let fb_doc = parse_single_json(&fallback_skip.stdout);
    let fb_cpvs: Vec<&str> = fb_doc["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["cpv"].as_str().unwrap())
        .collect();
    assert_eq!(fb_cpvs, vec!["app-misc/indep-d-1.0"]);
}

#[test]
fn resume_backup_fallback_oneshot_legacy_myopts_and_mixed_ebuild_binary_types() {
    let mut rf = ResumeFixture::new("portage-compat");
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "bin-pkg-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "src-pkg-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });

    let eroot = rf.eroot_str();
    // 1. Hand-crafted Portage 3.0.83 mtimedb with ONLY `resume_backup`, legacy
    //    array `myopts` (including `--oneshot` + ephemeral `--ask`/`--tree`),
    //    and preserved `ldpath`/`updates` keys.
    rf.write_mtimedb(&json!({
        "info": {"/usr/share/info": 900},
        "ldpath": {"/lib64": 901, "/usr/lib64": 902},
        "starttime": 903,
        "updates": {"/var/db/repos/gentoo/profiles/updates/2Q-2026": 904},
        "version": "3.0.83",
        "resume_backup": {
            "favorites": ["app-misc/bin-pkg"],
            "mergelist": [
                ["binary", eroot, "app-misc/bin-pkg-1.0", "merge"]
            ],
            "myopts": ["--oneshot", "--usepkgonly", "--ask", "--tree", "--color"]
        }
    }));

    // `--resume -p --json` falls back to `resume_backup` in memory ONLY (no disk write).
    let before = fs::read(rf.mtimedb_path()).ok();
    let p_backup = rf.run_top(&["--resume", "-p", "--json"]);
    assert_eq!(p_backup.status.code(), Some(0));
    let p_doc = parse_single_json(&p_backup.stdout);
    assert_eq!(p_doc["actions"][0]["cpv"], json!("app-misc/bin-pkg-1.0"));
    assert_eq!(p_doc["actions"][0]["kind"], json!("binpkg"));
    assert_file_unchanged(&rf.mtimedb_path(), before);

    // Live `--resume` promotes `resume_backup`, ignores ephemeral `--ask`,
    // honors legacy `--oneshot` (leaving `@world` untouched), and preserves Portage metadata.
    let live = rf.run_top(&["--resume"]);
    assert_eq!(
        live.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&live.stderr)
    );
    assert!(rf.has_vdb("app-misc", "bin-pkg-1.0"));
    assert!(
        rf.read_world().is_empty(),
        "saved --oneshot must keep @world untouched: {:?}",
        rf.read_world()
    );
    let after = rf.read_mtimedb().expect("mtimedb preserved");
    assert!(after.get("resume").is_none());
    assert!(after.get("resume_backup").is_none());
    assert_eq!(after["ldpath"], json!({"/lib64": 901, "/usr/lib64": 902}));
    assert_eq!(
        after["updates"]["/var/db/repos/gentoo/profiles/updates/2Q-2026"],
        json!(904)
    );
    assert_eq!(after["version"], json!("3.0.83"));

    // 2. Mixed `ebuild` + `binary` entries preserve their exact action kinds
    //    even when a binpkg exists for the `ebuild`-typed entry!
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", eroot, "app-misc/src-pkg-1.0", "merge"],
                ["binary", eroot, "app-misc/bin-pkg-1.0", "merge"]
            ],
            "myopts": {"--usepkg": true, "--emptytree": true}
        }
    }));
    let mixed = rf.run_top(&["--resume", "-p", "--json"]);
    assert_eq!(
        mixed.status.code(),
        Some(0),
        "stderr={}",
        String::from_utf8_lossy(&mixed.stderr)
    );
    let m_doc = parse_single_json(&mixed.stdout);
    let kinds: std::collections::BTreeMap<&str, &str> = m_doc["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["cpv"].as_str().unwrap(), a["kind"].as_str().unwrap()))
        .collect();
    assert_eq!(kinds.get("app-misc/src-pkg-1.0"), Some(&"ebuild"));
    assert_eq!(kinds.get("app-misc/bin-pkg-1.0"), Some(&"binpkg"));
}

#[test]
fn cli_keep_going_override_takes_precedence_over_saved_myopts() {
    let mut rf = ResumeFixture::new("cli-override");
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "aaa-fail-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: true,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "zzz-ok-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    let eroot = rf.eroot_str();
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/aaa-fail", "dev-libs/zzz-ok"],
            "mergelist": [
                ["binary", eroot, "app-misc/aaa-fail-1.0", "merge"],
                ["binary", eroot, "dev-libs/zzz-ok-1.0", "merge"]
            ],
            "myopts": {"--keep-going": true, "--usepkgonly": true}
        }
    }));

    // CLI `--keep-going=n` overrides saved `--keep-going: true`, and `-j1`
    // ensures deterministic stop before `zzz-ok-1.0` merges.
    let out = rf.run_top(&["--resume", "--keep-going=n", "-j1"]);
    assert_eq!(out.status.code(), Some(1));
    assert!(!rf.has_vdb("dev-libs", "zzz-ok-1.0"));
    let db = rf.read_mtimedb().unwrap();
    assert_eq!(
        db["resume"]["myopts"].get("--keep-going"),
        Some(&json!("n")),
        "explicit --keep-going=n must persist \"n\" so EMERGE_DEFAULT_OPTS cannot re-enable it: {}",
        db["resume"]["myopts"]
    );
    assert_eq!(
        db["resume"]["mergelist"][0][2],
        json!("app-misc/aaa-fail-1.0")
    );
}

#[test]
fn parallel_failed_later_package_is_promoted_to_index_zero() {
    let mut rf = ResumeFixture::new("promote-failed");
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "aaa-base-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "bbb-mid-1.0",
        rdepend: "app-misc/aaa-base",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "ccc-top-1.0",
        rdepend: "app-misc/bbb-mid",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "zzz-fail-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: true,
    });

    // Confirm plan order places `dev-libs/zzz-fail-1.0` AFTER `app-misc/aaa-base-1.0`.
    let preview = rf.run_weave(&[
        "-p",
        "-K",
        "--json",
        "app-misc/ccc-top",
        "dev-libs/zzz-fail",
    ]);
    assert_eq!(preview.status.code(), Some(0));
    let plan = parse_single_json(&preview.stdout);
    let plan_cpvs: Vec<&str> = plan["actions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|a| a["cpv"].as_str().unwrap())
        .collect();
    let zzz_idx = plan_cpvs
        .iter()
        .position(|&c| c == "dev-libs/zzz-fail-1.0")
        .expect("zzz-fail in plan");
    assert!(
        zzz_idx > 0,
        "expected zzz-fail after index 0: {plan_cpvs:?}"
    );

    // Live parallel run without `--keep-going`: `zzz-fail-1.0` fails and MUST
    // be promoted to index 0 of remaining `mtimedb["resume"]["mergelist"]`.
    let out = rf.run_weave(&["-K", "-j2", "app-misc/ccc-top", "dev-libs/zzz-fail"]);
    assert_eq!(out.status.code(), Some(1));
    let db = rf.read_mtimedb().expect("mtimedb persisted");
    let remaining: Vec<&str> = db["resume"]["mergelist"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e[2].as_str().unwrap())
        .collect();
    assert_eq!(
        remaining.first().copied(),
        Some("dev-libs/zzz-fail-1.0"),
        "failed later package must be promoted to index 0: {remaining:?}"
    );
}

#[test]
fn resume_mtimedb_populates_and_prunes_binpkgs_metadata_with_build_id_pinning() {
    let mut rf = ResumeFixture::new("binpkgs-build-id");
    // Multi-instance binpkg for `dev-libs/multi-1.0`: BUILD_ID 1 has USE="",
    // BUILD_ID 2 has USE="extra" (corrupt so it fails and remains in mtimedb).
    rf.add_binpkg_with_build_id(
        BinpkgSpec {
            cat: "dev-libs",
            pf: "multi-1.0",
            rdepend: "",
            iuse: "extra",
            use_enabled: "",
            corrupt: false,
        },
        1,
    );
    let size_b2 = rf.add_binpkg_with_build_id(
        BinpkgSpec {
            cat: "dev-libs",
            pf: "multi-1.0",
            rdepend: "",
            iuse: "extra",
            use_enabled: "extra",
            corrupt: true,
        },
        2,
    );
    rf.add_binpkg_with_build_id(
        BinpkgSpec {
            cat: "app-misc",
            pf: "done-1.0",
            rdepend: "",
            iuse: "",
            use_enabled: "",
            corrupt: false,
        },
        1,
    );
    fs::write(
        rf.fx.dir.join("etc/portage/package.use"),
        "dev-libs/multi extra\n",
    )
    .unwrap();

    let out = rf.run_weave(&["-K", "--keep-going", "dev-libs/multi", "app-misc/done"]);
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(rf.has_vdb("app-misc", "done-1.0"));
    assert!(!rf.has_vdb("dev-libs", "multi-1.0"));

    // `app-misc/done-1.0` was merged and pruned from `binpkgs`; `dev-libs/multi-1.0`
    // remains with exact Portage 3.0.83 JSON types pinning `BUILD_ID: 2`.
    let db = rf.read_mtimedb().expect("mtimedb written");
    assert_eq!(
        db["resume"]["binpkgs"],
        json!([{
            "BUILD_ID": 2,
            "BUILD_TIME": 1700000000,
            "CPV": "dev-libs/multi-1.0",
            "EROOT": rf.eroot_str(),
            "MTIME": 1700000000,
            "SIZE": size_b2,
        }])
    );

    // Binpkg whose `Packages` stanza omits `BUILD_TIME` must emit `"BUILD_TIME": null`
    // (matching Portage 3.0.83 `_pkg_str` `None` rather than `0`).
    let size_nobt = rf.add_binpkg_with_build_id(
        BinpkgSpec {
            cat: "dev-libs",
            pf: "no-btime-1.0",
            rdepend: "",
            iuse: "",
            use_enabled: "",
            corrupt: true,
        },
        1,
    );
    if let Some(stanza) = rf.stanzas.last_mut() {
        *stanza = stanza
            .lines()
            .filter(|l| !l.starts_with("BUILD_TIME:"))
            .collect::<Vec<_>>()
            .join("\n");
    }
    rf.flush_packages_index();
    let nobt_out = rf.run_weave(&["-K", "dev-libs/no-btime"]);
    assert_eq!(nobt_out.status.code(), Some(1));
    let db_nobt = rf.read_mtimedb().expect("mtimedb written");
    assert_eq!(
        db_nobt["resume"]["binpkgs"],
        json!([{
            "BUILD_ID": 1,
            "BUILD_TIME": Value::Null,
            "CPV": "dev-libs/no-btime-1.0",
            "EROOT": rf.eroot_str(),
            "MTIME": 1700000000,
            "SIZE": size_nobt,
        }])
    );

    // Ebuild-only waves omit `binpkgs` from `mtimedb["resume"]`.
    rf.fx
        .add_pkg("app-misc", "src-fail-1.0", "amd64", "MIT", "", "");
    let src_out = rf.run_weave(&["app-misc/src-fail"]);
    assert_eq!(src_out.status.code(), Some(1));
    let db2 = rf.read_mtimedb().expect("mtimedb written");
    assert!(
        db2["resume"].get("binpkgs").is_none(),
        "ebuild-only resume wave must omit binpkgs: {}",
        db2["resume"]
    );

    // Strict `len(mergelist) > 1` (`VDB-14`): seeding a 1-entry `resume` with no
    // `resume_backup` and starting a new failing wave must NOT rotate the 1-entry
    // list into `resume_backup` (matching Portage `_emerge/actions.py:902`).
    let eroot = rf.eroot_str();
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/solo-prior"],
            "mergelist": [["ebuild", eroot, "app-misc/solo-prior-1.0", "merge"]],
            "myopts": {"--update": true}
        }
    }));
    let solo_out = rf.run_weave(&["app-misc/src-fail"]);
    assert_eq!(solo_out.status.code(), Some(1));
    let db_solo = rf.read_mtimedb().expect("mtimedb written");
    assert!(
        db_solo.get("resume_backup").is_none(),
        "1-entry prior resume must NOT rotate into resume_backup: {db_solo}"
    );
}

#[test]
fn o05_resume_filters_cross_root_and_prioritizes_saved_myopts_over_default_opts() {
    let mut rf = ResumeFixture::new("o05-root-myopts");
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "aaa-fail-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: true,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "dev-libs",
        pf: "zzz-ok-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    rf.add_binpkg(BinpkgSpec {
        cat: "app-misc",
        pf: "other-root-1.0",
        rdepend: "",
        iuse: "",
        use_enabled: "",
        corrupt: false,
    });
    let eroot = rf.eroot_str();
    rf.write_mtimedb(&json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["app-misc/aaa-fail", "dev-libs/zzz-ok"],
            "mergelist": [
                ["binary", "/", "app-misc/other-root-1.0", "merge"],
                ["binary", eroot, "app-misc/aaa-fail-1.0", "merge"],
                ["binary", eroot, "dev-libs/zzz-ok-1.0", "merge"]
            ],
            "myopts": {"--keep-going": "n", "--usepkgonly": true}
        }
    }));

    // Even with EMERGE_DEFAULT_OPTS="--keep-going=y", saved `"--keep-going": "n"`
    // wins (so `zzz-ok-1.0` is NOT merged after `aaa-fail-1.0` fails), and the
    // cross-root `"/"` entry (from a mixed Portage BROOT/ROOT wave) is NOT
    // merged into `eroot`.
    let root = rf.fx.root_str();
    let out = rf.fx.run(
        &["--config-root", root, "--root", root, "--resume", "-j1"],
        &[("EMERGE_DEFAULT_OPTS", "--keep-going=y")],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(!rf.has_vdb("app-misc", "other-root-1.0"));
    assert!(!rf.has_vdb("dev-libs", "zzz-ok-1.0"));

    // Persisted `myopts` retains `"--keep-going": "n"` across repeated `--resume`,
    // and the foreign-root entry is never rewritten into `eroot`.
    let db = rf.read_mtimedb().expect("mtimedb written");
    assert_eq!(
        db["resume"]["myopts"].get("--keep-going"),
        Some(&json!("n")),
        "saved false --keep-going must survive repeated --resume: {}",
        db["resume"]["myopts"]
    );
    let ml = db["resume"]["mergelist"].as_array().unwrap();
    assert!(
        !ml.iter()
            .any(|e| e[1] == eroot && e[2] == "app-misc/other-root-1.0"),
        "foreign-root entry must never be retargeted to eroot: {ml:?}"
    );
}

#[test]
fn resume_newrepo_keeps_preferred_origin_and_explicit_pins() {
    let rf = ResumeFixture::new("newrepo");
    rf.fx.add_pkg("app-misc", "demo-1", "amd64", "MIT", "", "");
    rf.add_vdb("app-misc", "demo-1", "");
    let overlay = rf.fx.dir.join("overlay");
    let rel = "metadata/md5-cache/app-misc/demo-1";
    fs::create_dir_all(overlay.join("metadata/md5-cache/app-misc")).unwrap();
    fs::create_dir_all(overlay.join("profiles")).unwrap();
    fs::write(overlay.join("profiles/repo_name"), "overlay\n").unwrap();
    fs::write(overlay.join("metadata/layout.conf"), "masters = test\n").unwrap();
    fs::copy(rf.fx.repo_dir.join(rel), overlay.join(rel)).unwrap();
    rf.fx.write_repos_conf(&format!("[DEFAULT]\nmain-repo = test\n[test]\nlocation = {}\npriority = 10\n[overlay]\nlocation = {}\npriority = 20\n",rf.fx.repo_dir.display(),overlay.display()));
    for (favorite, expected) in [("@world", "overlay"), ("app-misc/demo::test", "test")] {
        rf.write_mtimedb(&json!({"resume":{"favorites":[favorite],"mergelist":[["ebuild",rf.eroot_str(),"app-misc/demo-1","merge"]],"myopts":{"--newrepo":true}}}));
        let out = rf.run_top(&["--resume", "-p", "--json"]);
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let doc = parse_single_json(&out.stdout);
        assert_eq!(doc["actions"][0]["repo"], expected, "{doc}");
    }
}
