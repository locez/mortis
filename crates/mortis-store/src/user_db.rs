//! Pure-Rust `/etc/passwd` and `/etc/group` lookup helpers rooted at an
//! arbitrary filesystem root (`/` for host lookups or `<ROOT>` for cross-root
//! operations).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use crate::config::join_under;

/// One parsed record from `<root>/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry {
    /// Login username (field 1).
    pub name: String,
    /// Numeric user ID (field 3).
    pub uid: u32,
    /// Primary numeric group ID (field 4).
    pub gid: u32,
    /// Home directory path (field 6).
    pub home: String,
}

/// One parsed record from `<root>/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry {
    /// Group name (field 1).
    pub name: String,
    /// Numeric group ID (field 3).
    pub gid: u32,
    /// Explicit supplementary member usernames (field 4, comma-separated).
    pub members: Vec<String>,
}

/// Parses all valid records from `/etc/passwd` text.
pub fn parse_passwd(text: &str) -> Vec<PasswdEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let _pw = fields.next();
        let (Some(uid_str), Some(gid_str)) = (fields.next(), fields.next()) else {
            continue;
        };
        let (Ok(uid), Ok(gid)) = (uid_str.parse::<u32>(), gid_str.parse::<u32>()) else {
            continue;
        };
        let _gecos = fields.next();
        let home = fields.next().unwrap_or("").to_owned();
        out.push(PasswdEntry {
            name: name.to_owned(),
            uid,
            gid,
            home,
        });
    }
    out
}

/// Parses all valid records from `/etc/group` text.
pub fn parse_group(text: &str) -> Vec<GroupEntry> {
    let mut out = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut fields = trimmed.split(':');
        let Some(name) = fields.next().filter(|s| !s.is_empty()) else {
            continue;
        };
        let _pw = fields.next();
        let Some(gid) = fields.next().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        let members = fields
            .next()
            .unwrap_or("")
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .map(str::to_owned)
            .collect();
        out.push(GroupEntry {
            name: name.to_owned(),
            gid,
            members,
        });
    }
    out
}

fn read_text_lossy(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

/// Looks up a user entry by login name in `<root>/etc/passwd`.
pub fn lookup_user_by_name(root: &Path, name: &str) -> Option<PasswdEntry> {
    let text = read_text_lossy(&join_under(root, "etc/passwd"))?;
    parse_passwd(&text).into_iter().find(|e| e.name == name)
}

/// Looks up a user entry by numeric UID in `<root>/etc/passwd`.
pub fn lookup_user_by_uid(root: &Path, uid: u32) -> Option<PasswdEntry> {
    let text = read_text_lossy(&join_under(root, "etc/passwd"))?;
    parse_passwd(&text).into_iter().find(|e| e.uid == uid)
}

/// Looks up the numeric UID for `name` in `<root>/etc/passwd`.
pub fn lookup_uid(root: &Path, name: &str) -> Option<u32> {
    lookup_user_by_name(root, name).map(|e| e.uid)
}

/// Looks up a group entry by group name in `<root>/etc/group`.
pub fn lookup_group_by_name(root: &Path, name: &str) -> Option<GroupEntry> {
    let text = read_text_lossy(&join_under(root, "etc/group"))?;
    parse_group(&text).into_iter().find(|e| e.name == name)
}

/// Looks up a group entry by numeric GID in `<root>/etc/group`.
pub fn lookup_group_by_gid(root: &Path, gid: u32) -> Option<GroupEntry> {
    let text = read_text_lossy(&join_under(root, "etc/group"))?;
    parse_group(&text).into_iter().find(|e| e.gid == gid)
}

/// Looks up the numeric GID for `name` in `<root>/etc/group`.
pub fn lookup_gid(root: &Path, name: &str) -> Option<u32> {
    lookup_group_by_name(root, name).map(|e| e.gid)
}

/// Collects the sorted, deduplicated supplementary GID set for `username`
/// (always including `primary_gid`, matching POSIX `initgroups(3)` semantics)
/// from `<root>/etc/group`.
pub fn lookup_supplementary_gids(root: &Path, username: &str, primary_gid: u32) -> Vec<u32> {
    let mut gids = BTreeSet::from([primary_gid]);
    if let Some(text) = read_text_lossy(&join_under(root, "etc/group")) {
        for group in parse_group(&text) {
            if group.members.iter().any(|m| m == username) {
                gids.insert(group.gid);
            }
        }
    }
    gids.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            static N: AtomicU64 = AtomicU64::new(0);
            let dir = std::env::temp_dir().join(format!(
                "mortis-userdb-{tag}-{}-{}",
                std::process::id(),
                N.fetch_add(1, Ordering::Relaxed)
            ));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(dir.join("etc")).unwrap();
            Self(dir)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn looks_up_users_groups_and_supplementary_gids_under_root() {
        let tmp = TempDir::new("basic");
        fs::write(
            tmp.0.join("etc/passwd"),
            concat!(
                "# comment\n",
                "root:x:0:0:root:/root:/bin/bash\n",
                "portage:x:250:250:portage:/var/tmp/portage:/bin/false\n",
                "malformed:line\n",
                "baduid:x:abc:100::/tmp:/bin/false\n",
            ),
        )
        .unwrap();
        fs::write(
            tmp.0.join("etc/group"),
            concat!(
                "# comment\n",
                "root:x:0:root\n",
                "wheel:x:10:root,alice\n",
                "portage:x:250:alice,portage\n",
                "builders:x:300:portage,bob\n",
                "extra:x:50:portage\n",
            ),
        )
        .unwrap();

        assert_eq!(lookup_uid(&tmp.0, "portage"), Some(250));
        assert_eq!(lookup_uid(&tmp.0, "nobody"), None);
        assert_eq!(lookup_gid(&tmp.0, "portage"), Some(250));
        assert_eq!(lookup_gid(&tmp.0, "missing"), None);

        let user = lookup_user_by_name(&tmp.0, "portage").unwrap();
        assert_eq!(user.uid, 250);
        assert_eq!(user.gid, 250);
        assert_eq!(user.home, "/var/tmp/portage");
        assert_eq!(lookup_user_by_uid(&tmp.0, 0).unwrap().name, "root");

        let grp = lookup_group_by_name(&tmp.0, "portage").unwrap();
        assert_eq!(grp.gid, 250);
        assert_eq!(grp.members, vec!["alice", "portage"]);
        assert_eq!(lookup_group_by_gid(&tmp.0, 10).unwrap().name, "wheel");

        assert_eq!(
            lookup_supplementary_gids(&tmp.0, "portage", 250),
            vec![50, 250, 300]
        );
        assert_eq!(lookup_supplementary_gids(&tmp.0, "unknown", 999), vec![999]);
    }

    #[test]
    fn missing_etc_files_return_none_or_primary_gid() {
        let tmp = TempDir::new("empty");
        assert_eq!(lookup_uid(&tmp.0, "root"), None);
        assert_eq!(lookup_gid(&tmp.0, "root"), None);
        assert_eq!(lookup_supplementary_gids(&tmp.0, "root", 0), vec![0]);
    }
}
