//! Integration and Portage 3.0.83 interoperability tests for `mortis_merge::mtimedb`.

use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use mortis_merge::mtimedb::{MtimeDb, ResumeEntry, ResumeList, ResumePkgType};
use serde_json::{Value, json};

static DIR_SEQ: AtomicU64 = AtomicU64::new(0);

/// Temp directory guard cleaned up automatically on drop.
struct TempEroot(PathBuf);

impl TempEroot {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("mortis-mtimedb-{tag}-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }

    fn write_raw(&self, contents: &[u8]) {
        let file = MtimeDb::path_for(self.path());
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, contents).unwrap();
    }
}

impl Drop for TempEroot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn entry(pkg_type: ResumePkgType, root: &str, cpv: &str) -> ResumeEntry {
    ResumeEntry {
        pkg_type,
        root: root.to_owned(),
        cpv: cpv.to_owned(),
        action: "merge".to_owned(),
    }
}

fn sample_resume(root: &str, cpvs: &[(ResumePkgType, &str)], favorites: &[&str]) -> ResumeList {
    let mut myopts = BTreeMap::new();
    myopts.insert("--deep".to_owned(), Value::Bool(true));
    myopts.insert("--jobs".to_owned(), json!(4));
    myopts.insert("--update".to_owned(), Value::Bool(true));
    ResumeList {
        mergelist: cpvs
            .iter()
            .map(|(kind, cpv)| entry(*kind, root, cpv))
            .collect(),
        favorites: favorites.iter().map(|s| (*s).to_owned()).collect(),
        myopts,
        binpkgs: None,
    }
}

#[test]
fn normalize_root_str_matches_portage_eroot() {
    assert_eq!(MtimeDb::normalize_root_str(Path::new("/")), "/");
    assert_eq!(MtimeDb::normalize_root_str(Path::new("")), "/");
    assert_eq!(MtimeDb::normalize_root_str(Path::new("///")), "/");
    assert_eq!(
        MtimeDb::normalize_root_str(Path::new("/tmp/foo")),
        "/tmp/foo/"
    );
    assert_eq!(
        MtimeDb::normalize_root_str(Path::new("/tmp/foo/")),
        "/tmp/foo/"
    );
    assert_eq!(
        MtimeDb::normalize_root_str(Path::new("/tmp//foo/./bar///")),
        "/tmp/foo/bar/"
    );
    assert_eq!(
        MtimeDb::normalize_root_str(Path::new("/tmp/a/../b")),
        "/tmp/b/"
    );
    assert_eq!(
        MtimeDb::path_for(Path::new("/tmp/root")),
        PathBuf::from("/tmp/root/var/cache/edb/mtimedb")
    );
}

#[test]
fn parses_portage_3_0_83_fixture_preserving_metadata_binpkgs_and_legacy_myopts() {
    let eroot = TempEroot::new("fixture");
    let norm = MtimeDb::normalize_root_str(eroot.path());

    // Realistic Portage 3.0.83 mtimedb with both object myopts (resume) and
    // legacy array myopts (resume_backup), binpkgs build_id metadata, legacy
    // `old`/`cur` migration, and unknown key cleanup.
    let fixture = json!({
        "info": {
            "/usr/share/info": 1797862748
        },
        "ldpath": {
            "/lib64": 1798051514,
            "/usr/lib64": 1798051514
        },
        "old": {
            "/var/db/repos/gentoo/profiles/updates/1Q-2026": 1775308583
        },
        "cur": { "deprecated": true },
        "bogus_key": 42,
        "starttime": 1798050000,
        "version": "3.0.83",
        "resume": {
            "binpkgs": [
                {
                    "BUILD_ID": 3,
                    "BUILD_TIME": 1798000000,
                    "CPV": "dev-libs/bar-2.0-r1",
                    "EROOT": norm,
                    "MTIME": 1798000123,
                    "SIZE": 65536
                }
            ],
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", norm, "dev-libs/foo-1.2.3", "merge"],
                ["binary", norm, "dev-libs/bar-2.0-r1", "merge"]
            ],
            "myopts": {
                "--deep": true,
                "--jobs": 4,
                "--load-average": 12.5,
                "--regex-search-auto": "y",
                "--update": true
            }
        },
        "resume_backup": {
            "favorites": ["app-misc/hello"],
            "mergelist": [
                ["ebuild", norm, "app-misc/hello-2.12.3", "merge"]
            ],
            "myopts": ["--oneshot", "--update"]
        }
    });
    eroot.write_raw(serde_json::to_string_pretty(&fixture).unwrap().as_bytes());

    let (db, warning) = MtimeDb::load_lenient(eroot.path()).unwrap();
    assert!(warning.is_none());
    assert_eq!(db.preserved.get("version"), Some(&json!("3.0.83")));
    assert_eq!(db.preserved.get("starttime"), Some(&json!(1798050000)));
    assert_eq!(
        db.preserved.get("info"),
        Some(&json!({ "/usr/share/info": 1797862748 }))
    );
    assert_eq!(
        db.preserved.get("ldpath"),
        Some(&json!({ "/lib64": 1798051514, "/usr/lib64": 1798051514 }))
    );
    assert_eq!(
        db.preserved.get("updates"),
        Some(&json!({ "/var/db/repos/gentoo/profiles/updates/1Q-2026": 1775308583 }))
    );
    assert!(!db.preserved.contains_key("old"));
    assert!(!db.preserved.contains_key("cur"));
    assert!(!db.preserved.contains_key("bogus_key"));

    let resume = db.resume.as_ref().expect("resume present");
    assert_eq!(
        resume.mergelist,
        vec![
            entry(ResumePkgType::Ebuild, &norm, "dev-libs/foo-1.2.3"),
            entry(ResumePkgType::Binary, &norm, "dev-libs/bar-2.0-r1"),
        ]
    );
    assert_eq!(resume.favorites, vec!["@world"]);
    assert_eq!(resume.myopts.get("--jobs"), Some(&json!(4)));
    assert_eq!(resume.myopts.get("--load-average"), Some(&json!(12.5)));
    assert_eq!(resume.myopts.get("--regex-search-auto"), Some(&json!("y")));
    assert_eq!(resume.binpkgs.as_ref().map(Vec::len), Some(1));
    assert_eq!(resume.binpkgs.as_ref().unwrap()[0]["BUILD_ID"], json!(3));

    let backup = db.resume_backup.as_ref().expect("resume_backup present");
    assert_eq!(backup.favorites, vec!["app-misc/hello"]);
    assert_eq!(backup.myopts.get("--oneshot"), Some(&Value::Bool(true)));
    assert_eq!(backup.myopts.get("--update"), Some(&Value::Bool(true)));
    assert_eq!(backup.binpkgs, None);
}

#[test]
fn round_trip_save_produces_tab_indented_sorted_portage_json_and_python_interop() {
    let eroot = TempEroot::new("roundtrip");
    let norm = MtimeDb::normalize_root_str(eroot.path());

    let mut db = MtimeDb::default();
    db.preserved
        .insert("version".to_owned(), Value::String("3.0.83".to_owned()));
    db.preserved.insert(
        "ldpath".to_owned(),
        json!({ "/usr/lib64": 200, "/lib64": 100 }),
    );
    db.preserved
        .insert("info".to_owned(), json!({ "/usr/share/info": 300 }));
    db.preserved.insert(
        "updates".to_owned(),
        json!({ "/var/db/repos/gentoo/profiles/updates/1Q-2026": 400 }),
    );
    let mut resume = sample_resume(
        &norm,
        &[
            (ResumePkgType::Ebuild, "dev-libs/alpha-1.0"),
            (ResumePkgType::Binary, "dev-libs/beta-2.0"),
        ],
        &["@world"],
    );
    resume.binpkgs = Some(vec![json!({
        "SIZE": 4096,
        "BUILD_ID": 2,
        "CPV": "dev-libs/beta-2.0",
        "EROOT": norm,
        "BUILD_TIME": 1798000010,
        "MTIME": 1798000020
    })]);
    db.begin_resume(resume);
    db.save(eroot.path()).unwrap();

    let path = MtimeDb::path_for(eroot.path());
    let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o644);

    let raw = fs::read_to_string(&path).unwrap();
    assert!(!raw.ends_with('\n'), "Portage json.dumps omits trailing LF");
    assert!(raw.contains("\n\t\"info\": {\n\t\t\"/usr/share/info\": 300\n\t},"));
    assert!(raw.contains("\n\t\"ldpath\": {\n\t\t\"/lib64\": 100,\n\t\t\"/usr/lib64\": 200\n\t},"));

    // Verify top-level key sort order matches Portage `sort_keys=True`.
    let info_pos = raw.find("\t\"info\":").unwrap();
    let ldpath_pos = raw.find("\t\"ldpath\":").unwrap();
    let resume_pos = raw.find("\t\"resume\":").unwrap();
    let starttime_pos = raw.find("\t\"starttime\":").unwrap();
    let updates_pos = raw.find("\t\"updates\":").unwrap();
    let version_pos = raw.find("\t\"version\":").unwrap();
    assert!(info_pos < ldpath_pos);
    assert!(ldpath_pos < resume_pos);
    assert!(resume_pos < starttime_pos);
    assert!(starttime_pos < updates_pos);
    assert!(updates_pos < version_pos);

    // Verify no leftover temp files remain in var/cache/edb.
    let entries: Vec<_> = fs::read_dir(path.parent().unwrap())
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(entries, vec!["mtimedb"]);

    // Reload in Rust and verify lossless equality.
    let reloaded = MtimeDb::load(eroot.path()).unwrap();
    assert_eq!(reloaded, db);

    // Cross-check with host Python `json.loads` and Portage `MtimeDB` when present.
    let mut py_cmd = Command::new(if Path::new("/usr/bin/python3").is_file() {
        "/usr/bin/python3"
    } else {
        "python3"
    });
    py_cmd.args(["-I", "-X", "utf8"]);
    for (k, _) in std::env::vars_os() {
        if let Some(ks) = k.to_str()
            && (ks.starts_with("PORTAGE_")
                || ks.starts_with("SANDBOX_")
                || matches!(
                    ks,
                    "ROOT"
                        | "EROOT"
                        | "EPREFIX"
                        | "SYSROOT"
                        | "BROOT"
                        | "ESYSROOT"
                        | "ARCH"
                        | "CHOST"
                        | "CBUILD"
                        | "USE"
                        | "FEATURES"
                        | "DISTDIR"
                        | "PKGDIR"
                ))
        {
            py_cmd.env_remove(ks);
        }
    }
    if let Ok(output) = py_cmd
        .arg("-c")
        .arg(
            r#"
import json, sys
path = sys.argv[1]
raw = open(path, "r", encoding="utf-8").read()
data = json.loads(raw)
expected = json.dumps(data, ensure_ascii=False, indent="\t", sort_keys=True)
assert raw == expected, f"formatting mismatch:\nRAW:\n{raw}\nEXPECTED:\n{expected}"
assert data["resume"]["mergelist"][0][0] == "ebuild"
assert data["resume"]["mergelist"][1][0] == "binary"
try:
    from portage.util.mtimedb import MtimeDB
except ImportError:
    sys.exit(0)
mdb = MtimeDB(path)
assert mdb["info"] == {"/usr/share/info": 300}
assert mdb["ldpath"] == {"/lib64": 100, "/usr/lib64": 200}
assert len(mdb["resume"]["mergelist"]) == 2
mdb["updates"]["/var/db/repos/gentoo/profiles/updates/2Q-2026"] = 500
mdb.commit()
print("portage_verified")
"#,
        )
        .arg(&path)
        .output()
    {
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success(),
            "Python/Portage interop failed:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        // When Portage committed an update, Rust must reload Portage's rewrite
        // and preserve both Portage's new update timestamp and our resume list.
        let after_portage = MtimeDb::load(eroot.path()).unwrap();
        assert_eq!(after_portage.resume, db.resume);
        if stdout.contains("portage_verified") {
            assert_eq!(
                after_portage.preserved["updates"]["/var/db/repos/gentoo/profiles/updates/2Q-2026"],
                json!(500)
            );
        }
    }

    // Saving after draining resume preserves Portage metadata and omits "resume".
    let mut drained = MtimeDb::load(eroot.path()).unwrap();
    assert!(drained.mark_merged("dev-libs/alpha-1.0"));
    assert!(drained.mark_merged("dev-libs/beta-2.0"));
    assert!(drained.resume.is_none());
    drained.save(eroot.path()).unwrap();
    let final_db = MtimeDb::load(eroot.path()).unwrap();
    assert!(final_db.resume.is_none());
    assert_eq!(
        final_db.preserved["info"],
        json!({ "/usr/share/info": 300 })
    );
    assert_eq!(
        final_db.preserved["ldpath"],
        json!({ "/lib64": 100, "/usr/lib64": 200 })
    );
}

#[test]
fn lifecycle_begin_resume_mark_merged_promote_failed_skip_first_and_backup() {
    let root = "/";
    let mut db = MtimeDb::default();

    let first = sample_resume(
        root,
        &[
            (ResumePkgType::Ebuild, "dev-libs/a-1.0"),
            (ResumePkgType::Ebuild, "dev-libs/b-1.0"),
            (ResumePkgType::Binary, "dev-libs/c-1.0"),
            (ResumePkgType::Ebuild, "dev-libs/d-1.0"),
        ],
        &["@world"],
    );
    db.begin_resume(first.clone());
    assert_eq!(db.resume.as_ref(), Some(&first));
    assert!(db.resume_backup.is_none());

    // Starting a second resume rotates the first into resume_backup.
    let second = sample_resume(
        root,
        &[
            (ResumePkgType::Ebuild, "sys-apps/p1-1.0"),
            (ResumePkgType::Ebuild, "sys-apps/p2-1.0"),
            (ResumePkgType::Ebuild, "sys-apps/p3-1.0"),
            (ResumePkgType::Binary, "sys-apps/p4-1.0"),
        ],
        &["sys-apps/p4"],
    );
    db.begin_resume(second);
    assert_eq!(db.resume_backup.as_ref(), Some(&first));
    assert_eq!(db.resume.as_ref().unwrap().mergelist.len(), 4);

    // Parallel builds fail on p4 and p2 -> promote_failed_first moves them to
    // the front while preserving their relative mergelist order [p2, p4, p1, p3].
    assert!(db.promote_failed_first(&["sys-apps/p4-1.0".into(), "sys-apps/p2-1.0".into()]));
    let cpvs: Vec<&str> = db
        .resume
        .as_ref()
        .unwrap()
        .mergelist
        .iter()
        .map(|e| e.cpv.as_str())
        .collect();
    assert_eq!(
        cpvs,
        vec![
            "sys-apps/p2-1.0",
            "sys-apps/p4-1.0",
            "sys-apps/p1-1.0",
            "sys-apps/p3-1.0"
        ]
    );
    // Calling again with same failed set is a no-op (returns false).
    assert!(!db.promote_failed_first(&["sys-apps/p4-1.0".into(), "sys-apps/p2-1.0".into()]));
    assert!(!db.promote_failed_first(&["nonexistent/pkg-1.0".into()]));

    // `--skipfirst` skips p2-1.0 (the promoted failing package).
    let skipped = db.skip_first().expect("skips first merge entry");
    assert_eq!(skipped.cpv, "sys-apps/p2-1.0");

    // Step-by-step mark_merged removes remaining entries and clears `resume`
    // once empty while keeping `resume_backup` intact.
    assert!(!db.mark_merged("nonexistent/pkg-1.0"));
    assert!(db.mark_merged("sys-apps/p4-1.0"));
    assert!(db.mark_merged("sys-apps/p1-1.0"));
    assert!(db.resume.is_some());
    assert!(db.mark_merged("sys-apps/p3-1.0"));
    assert!(db.resume.is_none());
    assert_eq!(db.resume_backup.as_ref(), Some(&first));

    // When `resume` is absent, promote_backup_if_needed / active_or_backup
    // promotes `resume_backup` into `resume` (matching Portage).
    assert!(db.promote_backup_if_needed());
    assert_eq!(db.resume.as_ref(), Some(&first));
    assert!(db.resume_backup.is_none());
    assert!(!db.promote_backup_if_needed());
    assert_eq!(db.active_or_backup(), Some(&first));

    // Calling begin_resume with an empty list rotates active -> backup and leaves resume None.
    db.begin_resume(ResumeList::default());
    assert!(db.resume.is_none());
    assert_eq!(db.resume_backup.as_ref(), Some(&first));
    assert_eq!(db.active_or_backup(), Some(&first));
    assert!(db.resume_backup.is_none());
}

#[test]
fn rejects_stale_root_mismatch_and_invalid_resume_shapes() {
    let eroot = TempEroot::new("stale-root");
    let norm = MtimeDb::normalize_root_str(eroot.path());

    // `resume` targets unrelated "/other/root/" (not in Portage `trees`) -> dropped;
    // `resume_backup` matches temp eroot -> retained.
    let payload = json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "3.0.83",
        "resume": {
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", "/other/root/", "dev-libs/stale-1.0", "merge"]
            ],
            "myopts": { "--update": true }
        },
        "resume_backup": {
            "favorites": ["app-misc/good"],
            "mergelist": [
                ["ebuild", norm, "app-misc/good-1.0", "merge"]
            ],
            "myopts": { "--update": true }
        }
    });
    eroot.write_raw(serde_json::to_string(&payload).unwrap().as_bytes());

    let db = MtimeDb::load(eroot.path()).unwrap();
    assert!(db.resume.is_none(), "mismatched pkg_root must be rejected");
    assert_eq!(
        db.resume_backup.as_ref().unwrap().mergelist[0].cpv,
        "app-misc/good-1.0"
    );

    // Invalid binpkgs (non-object element) causes that resume list to be dropped.
    let bad_binpkgs = json!({
        "resume": {
            "binpkgs": ["not-an-object"],
            "favorites": ["@world"],
            "mergelist": [
                ["binary", norm, "app-misc/bad-1.0", "merge"]
            ],
            "myopts": {}
        }
    });
    eroot.write_raw(serde_json::to_string(&bad_binpkgs).unwrap().as_bytes());
    let db = MtimeDb::load(eroot.path()).unwrap();
    assert!(db.resume.is_none());

    // Mixed roots in a single mergelist invalidate the entire list (matching Portage).
    let mixed_roots = json!({
        "resume": {
            "binpkgs": [],
            "favorites": ["@world"],
            "mergelist": [
                ["ebuild", norm, "dev-libs/ok-1.0", "merge"],
                ["ebuild", "/other/root/", "dev-libs/foreign-1.0", "merge"]
            ],
            "myopts": {}
        }
    });
    eroot.write_raw(serde_json::to_string(&mixed_roots).unwrap().as_bytes());
    assert!(MtimeDb::load(eroot.path()).unwrap().resume.is_none());

    // Empty mergelist, bad myopts type, and missing favorites are all rejected.
    for invalid in [
        json!({"resume": {"favorites": [], "mergelist": [], "myopts": {}}}),
        json!({"resume": {"favorites": [], "mergelist": [["ebuild", norm, "a/b-1", "merge"]], "myopts": 42}}),
        json!({"resume": {"mergelist": [["ebuild", norm, "a/b-1", "merge"]], "myopts": {}}}),
        json!({"resume": {"favorites": [], "mergelist": [["unknown", norm, "a/b-1", "merge"]], "myopts": {}}}),
    ] {
        eroot.write_raw(serde_json::to_string(&invalid).unwrap().as_bytes());
        assert!(MtimeDb::load(eroot.path()).unwrap().resume.is_none());
    }

    // Empty `"binpkgs": []` (as written by Portage 3.0.83) round-trips faithfully,
    // and malformed non-4-tuple entries are skipped without losing valid ones.
    let with_empty_binpkgs = json!({
        "resume": {
            "binpkgs": [],
            "favorites": ["app-editors/antigravity"],
            "mergelist": [
                ["short"],
                ["ebuild", norm, "dev-util/tool-1.0", "merge"]
            ],
            "myopts": { "--verbose": true }
        }
    });
    eroot.write_raw(
        serde_json::to_string(&with_empty_binpkgs)
            .unwrap()
            .as_bytes(),
    );
    let loaded = MtimeDb::load(eroot.path()).unwrap();
    let resume = loaded.resume.as_ref().expect("valid resume kept");
    assert_eq!(resume.binpkgs, Some(Vec::new()));
    assert_eq!(resume.mergelist.len(), 1);
    assert_eq!(resume.mergelist[0].cpv, "dev-util/tool-1.0");
    loaded.save(eroot.path()).unwrap();
    assert_eq!(MtimeDb::load(eroot.path()).unwrap(), loaded);

    // ResumePkgType string round-trip & invalid rejection.
    assert_eq!(ResumePkgType::Ebuild.to_string(), "ebuild");
    assert_eq!(ResumePkgType::Binary.to_string(), "binary");
    assert_eq!(
        "ebuild".parse::<ResumePkgType>().unwrap(),
        ResumePkgType::Ebuild
    );
    assert_eq!(
        "binary".parse::<ResumePkgType>().unwrap(),
        ResumePkgType::Binary
    );
    assert!("installed".parse::<ResumePkgType>().is_err());
}

#[test]
fn missing_empty_and_corrupt_files_recover_to_portage_defaults() {
    let eroot = TempEroot::new("recovery");

    // Missing file (ENOENT) -> default without warning.
    let (missing, warn) = MtimeDb::load_lenient(eroot.path()).unwrap();
    assert!(warn.is_none());
    assert_eq!(missing, MtimeDb::default());
    assert_eq!(missing.preserved.get("starttime"), Some(&json!(0)));
    assert_eq!(missing.preserved.get("version"), Some(&json!("")));
    assert_eq!(missing.preserved.get("info"), Some(&json!({})));
    assert_eq!(missing.preserved.get("ldpath"), Some(&json!({})));
    assert_eq!(missing.preserved.get("updates"), Some(&json!({})));

    // Empty file -> default without warning (matches Portage test_mtimedb.py).
    eroot.write_raw(b"");
    let (empty, warn) = MtimeDb::load_lenient(eroot.path()).unwrap();
    assert!(warn.is_none());
    assert_eq!(empty, MtimeDb::default());

    // Corrupt JSON -> default + warning (load() also succeeds with defaults).
    eroot.write_raw(b"{not valid json");
    let (corrupt, warn) = MtimeDb::load_lenient(eroot.path()).unwrap();
    assert!(warn.is_some());
    assert_eq!(corrupt, MtimeDb::default());
    assert_eq!(MtimeDb::load(eroot.path()).unwrap(), MtimeDb::default());

    // Valid JSON but non-object top-level value -> default + warning.
    eroot.write_raw(b"[1, 2, 3]");
    let (non_obj, warn) = MtimeDb::load_lenient(eroot.path()).unwrap();
    assert!(warn.is_some());
    assert_eq!(non_obj, MtimeDb::default());

    // Invalid UTF-8 bytes -> default + warning.
    eroot.write_raw(&[0xff, 0xfe, 0xfd]);
    let (bad_utf8, warn) = MtimeDb::load_lenient(eroot.path()).unwrap();
    assert!(warn.is_some());
    assert_eq!(bad_utf8, MtimeDb::default());
}

#[test]
fn replace_resume_clears_stale_installed_and_extra_while_preserving_backup() {
    let eroot = TempEroot::new("replace-resume");
    let norm = MtimeDb::normalize_root_str(eroot.path());
    let raw = json!({
        "info": {},
        "ldpath": {},
        "starttime": 0,
        "updates": {},
        "version": "",
        "resume": {
            "favorites": ["@world"],
            "mergelist": [
                ["installed", norm, "app-misc/blocker-1.0", "uninstall"],
                ["ebuild", norm, "app-misc/a-1.0", "merge"],
                ["ebuild", norm, "app-misc/b-1.0", "merge"]
            ],
            "myopts": {},
            "custom_emerge_key": "stale"
        },
        "resume_backup": {
            "favorites": ["dev-libs/prev"],
            "mergelist": [
                ["ebuild", norm, "dev-libs/prev-1.0", "merge"],
                ["ebuild", norm, "dev-libs/prev2-1.0", "merge"]
            ],
            "myopts": {}
        }
    });
    eroot.write_raw(serde_json::to_string_pretty(&raw).unwrap().as_bytes());

    let mut db = MtimeDb::load(eroot.path()).unwrap();
    assert_eq!(db.resume_installed_entries().len(), 1);
    db.replace_resume(ResumeList {
        mergelist: vec![ResumeEntry {
            pkg_type: ResumePkgType::Ebuild,
            root: norm.clone(),
            cpv: "app-misc/b-1.0".into(),
            action: "merge".into(),
        }],
        favorites: vec!["@world".into()],
        myopts: Default::default(),
        binpkgs: None,
    });
    assert!(db.resume_installed_entries().is_empty());
    assert!(
        db.resume_backup.is_some(),
        "replace_resume must preserve resume_backup"
    );
    db.save(eroot.path()).unwrap();

    let mut reloaded = MtimeDb::load(eroot.path()).unwrap();
    assert!(reloaded.resume_installed_entries().is_empty());
    assert!(reloaded.resume_backup.is_some());
    assert!(reloaded.mark_merged("app-misc/b-1.0"));
    assert!(
        reloaded.resume.is_none(),
        "clearing stale resume_installed lets mark_merged clear resume to None"
    );
    let raw_saved: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(MtimeDb::path_for(eroot.path())).unwrap())
            .unwrap();
    assert!(raw_saved["resume"].get("custom_emerge_key").is_none());
}
