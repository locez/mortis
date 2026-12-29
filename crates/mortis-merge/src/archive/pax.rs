//! Streaming ustar/GNU/PAX tar header parser and cumulative decompressed byte /
//! xattr memory budget enforcement (`S-12`, `M-03`).

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::MergeError;

use super::arch;

pub(super) const TAR_BLOCK: usize = 512;
const MAX_CONTROL_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_EXT_HEADERS_PER_ENTRY: usize = 64;
pub(super) const XATTR_ENTRY_OVERHEAD: usize = 64;
const MAX_FULL_XATTR_BYTES: usize = 64 * 1024 * 1024;

/// Upper bounds protecting extraction against tar/decompression bombs (`S-12`, `M-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct ExtractLimits {
    pub(super) max_entries: usize,
    pub(super) max_total_bytes: u64,
    pub(super) max_xattr_bytes: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ExtractPolicy {
    Full,
    MetadataOnly,
}

impl ExtractPolicy {
    pub(super) fn default_limits(self) -> ExtractLimits {
        match self {
            // Generous ceiling over largest Gentoo packages (~300k entries / ~15 GiB).
            Self::Full => ExtractLimits {
                max_entries: 1_000_000,
                max_total_bytes: 32 * 1024 * 1024 * 1024,
                max_xattr_bytes: MAX_FULL_XATTR_BYTES,
            },
            // `metadata.tar` holds ~30-100 small VDB files and needs no xattrs.
            Self::MetadataOnly => ExtractLimits {
                max_entries: 4_096,
                max_total_bytes: 128 * 1024 * 1024,
                max_xattr_bytes: 0,
            },
        }
    }
}

/// Cumulative byte and xattr memory budget enforced across tar headers,
/// PAX/GNU control headers, payloads, and hardlink xattr propagation (`M-03`).
pub(super) struct TarReadBudget {
    total_bytes: u64,
    max_total_bytes: u64,
    store_xattrs: bool,
    xattr_bytes: usize,
    max_xattr_bytes: usize,
}

impl TarReadBudget {
    pub(super) fn from_policy(policy: ExtractPolicy, limits: ExtractLimits) -> Self {
        Self {
            total_bytes: 0,
            max_total_bytes: limits.max_total_bytes,
            store_xattrs: policy == ExtractPolicy::Full,
            xattr_bytes: 0,
            max_xattr_bytes: limits.max_xattr_bytes,
        }
    }

    pub(super) fn outer(file_len: u64) -> Self {
        Self {
            total_bytes: 0,
            max_total_bytes: file_len,
            store_xattrs: false,
            xattr_bytes: 0,
            max_xattr_bytes: 0,
        }
    }

    pub(super) fn charge_bytes(&mut self, delta: u64) -> Result<(), MergeError> {
        self.total_bytes = self
            .total_bytes
            .checked_add(delta)
            .filter(|&sum| sum <= self.max_total_bytes)
            .ok_or_else(|| {
                arch(format!(
                    "tar archive exceeds decompressed size limit ({} bytes)",
                    self.max_total_bytes
                ))
            })?;
        Ok(())
    }

    pub(super) fn charge_xattr_cost(&mut self, cost: usize) -> Result<(), MergeError> {
        self.xattr_bytes = self
            .xattr_bytes
            .checked_add(cost)
            .filter(|&sum| sum <= self.max_xattr_bytes)
            .ok_or_else(|| {
                arch(format!(
                    "tar archive exceeds xattr memory limit ({} bytes)",
                    self.max_xattr_bytes
                ))
            })?;
        Ok(())
    }
}

pub(super) fn xattr_entry_cost(key_len: usize, val_len: usize) -> Result<usize, MergeError> {
    key_len
        .checked_add(val_len)
        .and_then(|n| n.checked_add(XATTR_ENTRY_OVERHEAD))
        .ok_or_else(|| arch("tar xattr size overflow"))
}

#[derive(Default)]
pub(super) struct PaxState {
    path: Option<String>,
    linkpath: Option<String>,
    size: Option<u64>,
    mtime: Option<SystemTime>,
    uid: Option<u32>,
    gid: Option<u32>,
    uname: Option<String>,
    gname: Option<String>,
    xattrs: BTreeMap<String, Vec<u8>>,
    xattrs_cost: usize,
}

impl PaxState {
    fn is_empty(&self) -> bool {
        self.path.is_none()
            && self.linkpath.is_none()
            && self.size.is_none()
            && self.mtime.is_none()
            && self.uid.is_none()
            && self.gid.is_none()
            && self.uname.is_none()
            && self.gname.is_none()
            && self.xattrs.is_empty()
    }
}

pub(super) struct TarEntryMeta {
    pub(super) typeflag: u8,
    pub(super) path: String,
    pub(super) linkpath: String,
    pub(super) size: u64,
    pub(super) mode: u32,
    pub(super) uid: u32,
    pub(super) gid: u32,
    pub(super) uname: String,
    pub(super) gname: String,
    pub(super) mtime: SystemTime,
    pub(super) xattrs: BTreeMap<String, Vec<u8>>,
}

pub(super) fn next_tar_entry(
    reader: &mut dyn Read,
    global_pax: &mut PaxState,
    budget: &mut TarReadBudget,
) -> Result<Option<TarEntryMeta>, MergeError> {
    let (mut next_pax, mut hdr) = (PaxState::default(), [0u8; TAR_BLOCK]);
    let mut ext_headers = 0usize;
    loop {
        let mut total = 0;
        while total < TAR_BLOCK {
            match reader.read(&mut hdr[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(arch(format!("tar read: {e}"))),
            }
        }
        if total == 0 || (total == TAR_BLOCK && hdr.iter().all(|&b| b == 0)) {
            if !next_pax.is_empty() {
                return Err(arch("dangling tar ext header"));
            }
            return Ok(None);
        }
        if total < TAR_BLOCK {
            return Err(arch("truncated tar header"));
        }
        budget.charge_bytes(TAR_BLOCK as u64)?;
        let is_ustar = verify_tar_header(&hdr)?;
        let raw_size = parse_tar_num(&hdr[124..136])?;
        match hdr[156] {
            b'L' | b'K' | b'x' | b'g' => {
                ext_headers += 1;
                if ext_headers > MAX_EXT_HEADERS_PER_ENTRY {
                    return Err(arch("excessive consecutive tar extended headers"));
                }
                if raw_size > MAX_CONTROL_BYTES {
                    return Err(arch("tar ext header exceeds size limit"));
                }
                let padded_raw = raw_size
                    .checked_next_multiple_of(TAR_BLOCK as u64)
                    .ok_or_else(|| arch("tar ext header size overflow"))?;
                budget.charge_bytes(padded_raw)?;
                let mut bytes = vec![0u8; raw_size as usize];
                reader
                    .read_exact(&mut bytes)
                    .map_err(|e| arch(e.to_string()))?;
                discard_exact(reader, padded_raw - raw_size)?;
                match hdr[156] {
                    b'L' => _ = next_pax.path.get_or_insert(cstr_utf8(&bytes)?.to_owned()),
                    b'K' => {
                        _ = next_pax
                            .linkpath
                            .get_or_insert(cstr_utf8(&bytes)?.to_owned())
                    }
                    b'x' => parse_pax_records(&bytes, &mut next_pax, budget)?,
                    b'g' => parse_pax_records(&bytes, global_pax, budget)?,
                    _ => unreachable!(),
                }
                continue;
            }
            b'3' | b'4' => return Err(arch("device file not allowed in package archive")),
            _ => {}
        }
        let (n, p) = (
            cstr_utf8(&hdr[0..100])?,
            if is_ustar {
                cstr_utf8(&hdr[345..500])?
            } else {
                ""
            },
        );
        let def_path = if p.is_empty() {
            n.to_owned()
        } else {
            format!("{p}/{n}")
        };
        let path = next_pax
            .path
            .or_else(|| global_pax.path.clone())
            .unwrap_or(def_path);
        let linkpath = next_pax
            .linkpath
            .or_else(|| global_pax.linkpath.clone())
            .unwrap_or(cstr_utf8(&hdr[157..257])?.to_owned());
        let size = next_pax.size.or(global_pax.size).unwrap_or(raw_size);
        let mode = (parse_octal(&hdr[100..108], true)? as u32) & 0o7777;
        let raw_uid =
            u32::try_from(parse_tar_num(&hdr[108..116])?).map_err(|_| arch("tar uid overflow"))?;
        let raw_gid =
            u32::try_from(parse_tar_num(&hdr[116..124])?).map_err(|_| arch("tar gid overflow"))?;
        let uid = next_pax.uid.or(global_pax.uid).unwrap_or(raw_uid);
        let gid = next_pax.gid.or(global_pax.gid).unwrap_or(raw_gid);
        let has_names = &hdr[257..265] != b"\0\0\0\0\0\0\0\0";
        let uname = next_pax
            .uname
            .or_else(|| global_pax.uname.clone())
            .unwrap_or(
                if has_names {
                    cstr_utf8(&hdr[265..297])?
                } else {
                    ""
                }
                .to_owned(),
            );
        let gname = next_pax
            .gname
            .or_else(|| global_pax.gname.clone())
            .unwrap_or(
                if has_names {
                    cstr_utf8(&hdr[297..329])?
                } else {
                    ""
                }
                .to_owned(),
            );
        let raw_mtime = if hdr[136] == 0xff {
            UNIX_EPOCH
        } else {
            UNIX_EPOCH
                .checked_add(Duration::from_secs(parse_tar_num(&hdr[136..148])?))
                .ok_or_else(|| arch("tar mtime overflow"))?
        };
        let mtime = next_pax.mtime.or(global_pax.mtime).unwrap_or(raw_mtime);
        let mut xattrs = if budget.store_xattrs && !global_pax.xattrs.is_empty() {
            budget.charge_xattr_cost(global_pax.xattrs_cost)?;
            global_pax.xattrs.clone()
        } else {
            BTreeMap::new()
        };
        xattrs.extend(next_pax.xattrs);
        let typeflag = if hdr[156] == 0 && path.ends_with('/') {
            b'5'
        } else {
            hdr[156]
        };
        return Ok(Some(TarEntryMeta {
            typeflag,
            path,
            linkpath,
            size,
            mode,
            uid,
            gid,
            uname,
            gname,
            mtime,
            xattrs,
        }));
    }
}

fn parse_pax_records(
    mut data: &[u8],
    state: &mut PaxState,
    budget: &mut TarReadBudget,
) -> Result<(), MergeError> {
    while !data.is_empty() {
        let sp = data
            .iter()
            .position(|&b| b == b' ')
            .ok_or_else(|| arch("malformed PAX"))?;
        let len: usize = std::str::from_utf8(&data[..sp])
            .ok()
            .and_then(|s| s.parse().ok())
            .ok_or_else(|| arch("invalid PAX length"))?;
        if len < sp + 2 || len > data.len() || data[len - 1] != b'\n' {
            return Err(arch("invalid PAX record length"));
        }
        let body = &data[sp + 1..len - 1];
        if let Some(eq) = body.iter().position(|&b| b == b'=') {
            let key = std::str::from_utf8(&body[..eq]).map_err(|_| arch("non-UTF-8 PAX key"))?;
            let val = &body[eq + 1..];
            if key.starts_with("GNU.sparse.") {
                return Err(arch(format!(
                    "unsupported PAX sparse file attribute '{key}'"
                )));
            } else if let Some(xattr) = key.strip_prefix("SCHILY.xattr.") {
                if budget.store_xattrs {
                    let cost = xattr_entry_cost(xattr.len(), val.len())?;
                    budget.charge_xattr_cost(cost)?;
                    let prev_cost = state
                        .xattrs
                        .get(xattr)
                        .map_or(0, |v| xattr.len() + v.len() + XATTR_ENTRY_OVERHEAD);
                    state.xattrs_cost = state.xattrs_cost - prev_cost + cost;
                    state.xattrs.insert(xattr.to_owned(), val.to_vec());
                }
            } else if matches!(
                key,
                "path" | "linkpath" | "size" | "mtime" | "uid" | "gid" | "uname" | "gname"
            ) {
                let s = std::str::from_utf8(val).map_err(|_| arch("non-UTF-8 PAX value"))?;
                let opt = (!s.is_empty()).then_some(s);
                match key {
                    "path" => state.path = opt.map(str::to_owned),
                    "linkpath" => state.linkpath = opt.map(str::to_owned),
                    "size" => {
                        state.size = opt
                            .map(|v| v.parse().map_err(|_| arch("PAX size")))
                            .transpose()?
                    }
                    "mtime" => state.mtime = opt.map(parse_pax_mtime).transpose()?,
                    "uid" => {
                        state.uid = opt
                            .map(|v| v.parse().map_err(|_| arch("PAX uid")))
                            .transpose()?
                    }
                    "gid" => {
                        state.gid = opt
                            .map(|v| v.parse().map_err(|_| arch("PAX gid")))
                            .transpose()?
                    }
                    "uname" => state.uname = opt.map(str::to_owned),
                    "gname" => state.gname = opt.map(str::to_owned),
                    _ => {}
                }
            }
        }
        data = &data[len..];
    }
    Ok(())
}

fn parse_pax_mtime(raw: &str) -> Result<SystemTime, MergeError> {
    if raw.starts_with('-') {
        return Ok(UNIX_EPOCH);
    }
    let (s, f) = raw.split_once('.').unwrap_or((raw, ""));
    let secs: u64 = s.parse().map_err(|_| arch("invalid PAX mtime"))?;
    if !f.bytes().all(|b| b.is_ascii_digit()) {
        return Err(arch("invalid PAX mtime"));
    }
    let mut nanos = 0u32;
    let mut scale = 100_000_000u32;
    for b in f.bytes().take(9) {
        nanos += u32::from(b - b'0') * scale;
        scale /= 10;
    }
    UNIX_EPOCH
        .checked_add(Duration::new(secs, nanos))
        .ok_or_else(|| arch("PAX mtime overflow"))
}

fn verify_tar_header(hdr: &[u8; TAR_BLOCK]) -> Result<bool, MergeError> {
    let expected = parse_octal(&hdr[148..156], false)?;
    let sum: u64 = hdr
        .iter()
        .enumerate()
        .map(|(i, &b)| u64::from(if (148..156).contains(&i) { b' ' } else { b }))
        .sum();
    if sum != expected {
        return Err(arch("tar header checksum mismatch"));
    }
    match &hdr[257..265] {
        b"ustar\x0000" => Ok(true),
        b"ustar  \0" | b"\0\0\0\0\0\0\0\0" => Ok(false),
        _ => Err(arch("unsupported tar magic")),
    }
}

fn cstr_utf8(field: &[u8]) -> Result<&str, MergeError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end]).map_err(|_| arch("non-UTF-8 tar field"))
}

fn parse_tar_num(field: &[u8]) -> Result<u64, MergeError> {
    if field.first() == Some(&0x80) {
        let mut acc = 0u64;
        for &b in &field[1..] {
            if acc > (u64::MAX >> 8) {
                return Err(arch("tar base-256 overflow"));
            }
            acc = (acc << 8) | u64::from(b);
        }
        return Ok(acc);
    }
    parse_octal(field, true)
}

fn parse_octal(field: &[u8], allow_empty: bool) -> Result<u64, MergeError> {
    match cstr_utf8(field)?.trim_matches([' ', '\0']) {
        "" if allow_empty => Ok(0),
        "" => Err(arch("empty octal field")),
        s => u64::from_str_radix(s, 8).map_err(|_| arch("invalid octal field")),
    }
}

pub(super) fn discard_exact(reader: &mut dyn Read, n: u64) -> Result<(), MergeError> {
    if n > 0
        && io::copy(&mut reader.take(n), &mut io::sink()).map_err(|e| arch(e.to_string()))? != n
    {
        return Err(arch("truncated tar payload"));
    }
    Ok(())
}
