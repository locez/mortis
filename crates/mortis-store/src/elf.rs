//! Pure-Rust safe ELF32/ELF64 (LE + BE) `PT_DYNAMIC` / `SHT_DYNAMIC` parser,
//! Portage multilib category classifier (`multilib_category.py`), and
//! `NEEDED.ELF.2` record parser (`NeededEntry.py`).
//!
//! Uses bounded seeks/reads over ELF headers, `PT_DYNAMIC`, optional
//! `SHT_DYNAMIC`, and `.dynstr` so multi-hundred-MiB unstripped binaries are
//! scanned in constant memory without loading the whole file into RAM.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path};

use crate::StoreError;
use crate::sys::safe_fs::open_regular_nofollow;

const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];
const ELFCLASS32: u8 = 1;
const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const ELFDATA2MSB: u8 = 2;
const ET_EXEC: u16 = 2;
const ET_DYN: u16 = 3;
const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const SHT_STRTAB: u32 = 3;
const SHT_DYNAMIC: u32 = 6;
const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_STRTAB: u64 = 5;
const DT_STRSZ: u64 = 10;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS_1: u64 = 0x6fff_fffb;
const DF_1_PIE: u64 = 0x0800_0000;

/// Safety caps on individual metadata tables and extracted dynamic strings
/// read from untrusted ELF binaries.
const MAX_PHDR_TABLE_BYTES: u64 = 4 * 1024 * 1024;
const MAX_SHDR_TABLE_BYTES: u64 = 16 * 1024 * 1024;
const MAX_DYNAMIC_BYTES: u64 = 16 * 1024 * 1024;
const MAX_STRTAB_BYTES: u64 = 32 * 1024 * 1024;
const MAX_NEEDED_ENTRIES: usize = 4_096;
const MAX_RUNPATH_ENTRIES: usize = 1_024;
const MAX_DYNSTR_TOKEN_BYTES: usize = 4_096;
const MAX_RPATH_RAW_BYTES: usize = 65_536;
const MAX_TOTAL_DYNSTR_BYTES: usize = 1024 * 1024;

/// One parsed entry of Portage `NEEDED.ELF.2` (`NeededEntry.py`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NeededEntry {
    /// ELF machine label (e.g. `X86_64`, `AARCH64`, `386`).
    pub arch: String,
    /// Absolute image path (e.g. `/usr/lib64/libfoo.so.1`).
    pub filename: String,
    /// `DT_SONAME` (empty if none).
    pub soname: String,
    /// `DT_RUNPATH` / `DT_RPATH` directories.
    pub runpaths: Vec<String>,
    /// `DT_NEEDED` sonames.
    pub needed: Vec<String>,
    /// Multilib category (e.g. `Some("x86_64")`).
    pub multilib_category: Option<String>,
}

impl NeededEntry {
    /// Returns the effective multilib category, falling back to Portage's
    /// approximate `e_machine` map when column 6 is absent.
    pub fn effective_category(&self) -> &str {
        self.multilib_category
            .as_deref()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| approx_multilib_category(&self.arch))
    }
}

/// Normalizes a root-relative path string into a clean leading-`/` path,
/// clamping `..` at `/` so it can never escape above `ROOT`.
pub fn normalize_elf_path(raw: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for comp in Path::new(raw).components() {
        match comp {
            Component::Normal(s) => {
                if let Some(t) = s.to_str() {
                    parts.push(t);
                }
            }
            Component::ParentDir => {
                parts.pop();
            }
            Component::RootDir | Component::CurDir | Component::Prefix(_) => {}
        }
    }
    if parts.is_empty() {
        "/".to_owned()
    } else {
        format!("/{}", parts.join("/"))
    }
}

/// Maps Portage `scanelf` `e_machine` labels to approximate multilib categories
/// when `NEEDED.ELF.2` column 6 is omitted (`LinkageMapELF.py`).
pub fn approx_multilib_category(arch: &str) -> &str {
    match arch {
        "386" => "x86_32",
        "68K" => "m68k_32",
        "AARCH64" => "arm_64",
        "ALPHA" => "alpha_64",
        "ARM" => "arm_32",
        "IA_64" => "ia64_64",
        "MIPS" => "mips_o32",
        "PARISC" => "hppa_64",
        "PPC" => "ppc_32",
        "PPC64" => "ppc_64",
        "S390" => "s390_64",
        "SH" => "sh_32",
        "SPARC" | "SPARC32PLUS" => "sparc_32",
        "SPARCV9" => "sparc_64",
        "X86_64" => "x86_64",
        other => other,
    }
}

/// Parses a `NEEDED.ELF.2` file into [`NeededEntry`] records, rejecting
/// malformed or NUL-containing lines.
pub fn parse_needed_elf_2(text: &str) -> Result<Vec<NeededEntry>, StoreError> {
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        out.push(parse_needed_elf_2_line(line, idx + 1)?);
    }
    Ok(out)
}

/// Lenient `NEEDED.ELF.2` parser used when scanning unrelated installed VDB
/// packages (`LinkageMapELF.py:349-362`): skips malformed or NUL-corrupted
/// lines instead of aborting.
pub fn parse_needed_elf_2_lenient(text: &str) -> Vec<NeededEntry> {
    let mut out = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim().is_empty() || line.contains('\0') {
            continue;
        }
        if let Ok(entry) = parse_needed_elf_2_line(line, idx + 1) {
            out.push(entry);
        }
    }
    out
}

fn parse_needed_elf_2_line(line: &str, line_no: usize) -> Result<NeededEntry, StoreError> {
    if line.contains('\0') {
        return Err(StoreError::Parse {
            what: "NEEDED.ELF.2".into(),
            line: Some(line_no),
            reason: format!("NUL byte in NEEDED.ELF.2 line: {line:?}"),
        });
    }
    let fields: Vec<&str> = line.split(';').collect();
    if fields.len() < 5 {
        return Err(StoreError::Parse {
            what: "NEEDED.ELF.2".into(),
            line: Some(line_no),
            reason: format!("wrong number of fields in NEEDED.ELF.2 line: {line}"),
        });
    }
    let multilib_category = fields
        .get(5)
        .copied()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let rpath_raw = if fields[3] == "  -  " { "" } else { fields[3] };
    let runpaths = rpath_raw
        .split(':')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let needed = fields[4]
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    Ok(NeededEntry {
        arch: fields[0].trim().to_owned(),
        filename: fields[1].trim().to_owned(),
        soname: fields[2].trim().to_owned(),
        runpaths,
        needed,
        multilib_category,
    })
}

/// Parses one ELF32/ELF64 binary at `path`, returning `Ok(None)` for non-ELF
/// or non-dynamic (`ET_REL` / static) files.
pub fn scan_elf_file(path: &Path, image_rel_path: &str) -> Result<Option<NeededEntry>, StoreError> {
    let mut file = open_regular_nofollow(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let file_len = file
        .metadata()
        .map_err(|source| StoreError::Io {
            path: path.to_path_buf(),
            source,
        })?
        .len();
    if file_len < 52 {
        return Ok(None);
    }

    let mut ehdr = [0u8; 64];
    let want = usize::try_from(file_len.min(64)).unwrap_or(64);
    read_exact_at(&mut file, path, 0, &mut ehdr[..want])?;
    if ehdr[..4] != ELF_MAGIC
        || !matches!(ehdr[4], ELFCLASS32 | ELFCLASS64)
        || !matches!(ehdr[5], ELFDATA2LSB | ELFDATA2MSB)
    {
        return Ok(None);
    }
    let is_64 = ehdr[4] == ELFCLASS64;
    let is_le = ehdr[5] == ELFDATA2LSB;
    if is_64 && want < 64 {
        return Ok(None);
    }

    let Some(hdr) = parse_ehdr(&ehdr[..want], is_64, is_le) else {
        return Ok(None);
    };
    if hdr.e_type != ET_EXEC && hdr.e_type != ET_DYN {
        return Ok(None);
    }

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dyn_range: Option<(u64, u64)> = None;
    let mut has_interp = false;

    let min_phdr = if is_64 { 56u16 } else { 32u16 };
    if hdr.e_phoff > 0
        && hdr.e_phnum > 0
        && hdr.e_phentsize >= min_phdr
        && let Some(ph_total) = u64::from(hdr.e_phnum).checked_mul(u64::from(hdr.e_phentsize))
        && let Some(ph_buf) = read_bounded_region(
            &mut file,
            path,
            file_len,
            hdr.e_phoff,
            ph_total,
            MAX_PHDR_TABLE_BYTES,
        )?
    {
        let entsz = usize::from(hdr.e_phentsize);
        for i in 0..usize::from(hdr.e_phnum) {
            let Some(off) = i.checked_mul(entsz) else {
                break;
            };
            let Some(p_type) = r32(&ph_buf, off, is_le) else {
                break;
            };
            let fields = if is_64 {
                off.checked_add(8)
                    .and_then(|o| r64(&ph_buf, o, is_le))
                    .zip(off.checked_add(16).and_then(|o| r64(&ph_buf, o, is_le)))
                    .zip(off.checked_add(32).and_then(|o| r64(&ph_buf, o, is_le)))
                    .map(|((po, pv), ps)| (po, pv, ps))
            } else {
                off.checked_add(4)
                    .and_then(|o| r32(&ph_buf, o, is_le))
                    .zip(off.checked_add(8).and_then(|o| r32(&ph_buf, o, is_le)))
                    .zip(off.checked_add(16).and_then(|o| r32(&ph_buf, o, is_le)))
                    .map(|((po, pv), ps)| (u64::from(po), u64::from(pv), u64::from(ps)))
            };
            let Some((p_offset, p_vaddr, p_filesz)) = fields else {
                break;
            };
            match p_type {
                PT_LOAD => loads.push((p_vaddr, p_offset, p_filesz)),
                PT_DYNAMIC => dyn_range = Some((p_offset, p_filesz)),
                PT_INTERP => has_interp = true,
                _ => {}
            }
        }
    }

    let mut sh_loaded = false;
    let mut sh_strtab_range: Option<(u64, u64)> = None;
    if dyn_range.is_none() {
        sh_loaded = true;
        let (sh_dyn, sh_str) = read_sht_dynamic(&mut file, path, file_len, &hdr, is_64, is_le)?;
        dyn_range = sh_dyn;
        sh_strtab_range = sh_str;
    }

    let Some((dyn_off, dyn_sz)) = dyn_range else {
        return Ok(None);
    };
    let Some(dyn_buf) = read_bounded_region(
        &mut file,
        path,
        file_len,
        dyn_off,
        dyn_sz,
        MAX_DYNAMIC_BYTES,
    )?
    else {
        return Ok(None);
    };

    let step = if is_64 { 16usize } else { 8usize };
    let mut strtab_vaddr: Option<u64> = None;
    let mut strtab_sz: Option<u64> = None;
    let mut soname_off: Option<u64> = None;
    let mut needed_offs: Vec<usize> = Vec::new();
    let mut rpath_off: Option<u64> = None;
    let mut runpath_off: Option<u64> = None;
    let mut is_pie = false;

    let mut pos = 0usize;
    while pos
        .checked_add(step)
        .is_some_and(|end| end <= dyn_buf.len())
    {
        let pair = if is_64 {
            r64(&dyn_buf, pos, is_le).zip(pos.checked_add(8).and_then(|o| r64(&dyn_buf, o, is_le)))
        } else {
            r32(&dyn_buf, pos, is_le)
                .zip(pos.checked_add(4).and_then(|o| r32(&dyn_buf, o, is_le)))
                .map(|(t, v)| (u64::from(t), u64::from(v)))
        };
        let Some((tag, val)) = pair else {
            break;
        };
        pos = match pos.checked_add(step) {
            Some(next) => next,
            None => break,
        };
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_STRTAB => strtab_vaddr = Some(val),
            DT_STRSZ => strtab_sz = Some(val),
            DT_SONAME => soname_off = Some(val),
            DT_NEEDED => {
                if needed_offs.len() < MAX_NEEDED_ENTRIES
                    && let Ok(o) = usize::try_from(val)
                {
                    needed_offs.push(o);
                }
            }
            DT_RPATH => rpath_off = Some(val),
            DT_RUNPATH => runpath_off = Some(val),
            DT_FLAGS_1 if (val & DF_1_PIE) != 0 => is_pie = true,
            _ => {}
        }
    }
    drop(dyn_buf);

    let mut strtab_range = strtab_vaddr
        .and_then(|va| vaddr_to_offset(&loads, va))
        .and_then(|(fo, seg_avail)| {
            let avail = file_len.checked_sub(fo)?.min(seg_avail);
            let sz = strtab_sz
                .map_or(avail, |s| s.min(avail))
                .min(MAX_STRTAB_BYTES);
            Some((fo, sz))
        });

    if strtab_range.is_none() {
        if !sh_loaded {
            let (_, sh_str) = read_sht_dynamic(&mut file, path, file_len, &hdr, is_64, is_le)?;
            sh_strtab_range = sh_str;
        }
        if let Some((so, ss)) = sh_strtab_range
            && let Some(avail) = file_len.checked_sub(so)
        {
            strtab_range = Some((so, ss.min(avail).min(MAX_STRTAB_BYTES)));
        }
    }

    let strtab = match strtab_range {
        Some((so, ss)) => read_bounded_region(&mut file, path, file_len, so, ss, MAX_STRTAB_BYTES)?
            .unwrap_or_default(),
        None => Vec::new(),
    };

    let filename = normalize_elf_path(image_rel_path);
    // Live Portage `misc-functions.sh` (bug #715162): infer implicit `soname = basename`
    // for non-PIE `ET_DYN` shared objects lacking an explicit `DT_SONAME`.
    // Reject `.dynstr` tokens containing delimiters or untrimmed whitespace so
    // `NEEDED.ELF.2` always round-trips cleanly.
    let implicit_soname = || -> String {
        if hdr.e_type == ET_DYN && !has_interp && !is_pie {
            Path::new(&filename)
                .file_name()
                .and_then(|s| s.to_str())
                .filter(|s| is_valid_soname_or_needed_token(s))
                .unwrap_or_default()
                .to_owned()
        } else {
            String::new()
        }
    };
    let soname = match soname_off {
        None => implicit_soname(),
        Some(raw_off) => match usize::try_from(raw_off)
            .ok()
            .and_then(|o| read_cstr(&strtab, o, MAX_DYNSTR_TOKEN_BYTES))
        {
            Some(s) if s.is_empty() => implicit_soname(),
            Some(s) if is_valid_soname_or_needed_token(&s) => s,
            _ => String::new(),
        },
    };
    let mut total_dynstr_bytes = soname.len();
    let mut needed = Vec::new();
    for o in needed_offs {
        let Some(s) = read_cstr(&strtab, o, MAX_DYNSTR_TOKEN_BYTES) else {
            continue;
        };
        if !is_valid_soname_or_needed_token(&s) {
            continue;
        }
        let Some(next_total) = total_dynstr_bytes.checked_add(s.len()) else {
            break;
        };
        if next_total > MAX_TOTAL_DYNSTR_BYTES {
            break;
        }
        total_dynstr_bytes = next_total;
        needed.push(s);
    }
    let rpath_str = runpath_off
        .or(rpath_off)
        .and_then(|o| usize::try_from(o).ok())
        .and_then(|o| read_cstr(&strtab, o, MAX_RPATH_RAW_BYTES))
        .unwrap_or_default();
    let mut runpaths = Vec::new();
    for part in rpath_str.split(':') {
        if runpaths.len() >= MAX_RUNPATH_ENTRIES {
            break;
        }
        if !is_valid_dynstr_token(part) {
            continue;
        }
        let Some(next_total) = total_dynstr_bytes.checked_add(part.len()) else {
            break;
        };
        if next_total > MAX_TOTAL_DYNSTR_BYTES {
            break;
        }
        total_dynstr_bytes = next_total;
        runpaths.push(part.to_owned());
    }

    Ok(Some(NeededEntry {
        arch: elf_arch_label(hdr.e_machine),
        filename,
        soname,
        runpaths,
        needed,
        multilib_category: compute_multilib_category(ehdr[4], hdr.e_machine, hdr.e_flags),
    }))
}

struct ElfHeader {
    e_type: u16,
    e_machine: u16,
    e_phoff: u64,
    e_shoff: u64,
    e_flags: u32,
    e_phentsize: u16,
    e_phnum: u16,
    e_shentsize: u16,
    e_shnum: u16,
}

fn parse_ehdr(bytes: &[u8], is_64: bool, is_le: bool) -> Option<ElfHeader> {
    let e_type = r16(bytes, 16, is_le)?;
    let e_machine = r16(bytes, 18, is_le)?;
    if is_64 {
        Some(ElfHeader {
            e_type,
            e_machine,
            e_phoff: r64(bytes, 32, is_le)?,
            e_shoff: r64(bytes, 40, is_le)?,
            e_flags: r32(bytes, 48, is_le)?,
            e_phentsize: r16(bytes, 54, is_le)?,
            e_phnum: r16(bytes, 56, is_le)?,
            e_shentsize: r16(bytes, 58, is_le)?,
            e_shnum: r16(bytes, 60, is_le)?,
        })
    } else {
        Some(ElfHeader {
            e_type,
            e_machine,
            e_phoff: u64::from(r32(bytes, 28, is_le)?),
            e_shoff: u64::from(r32(bytes, 32, is_le)?),
            e_flags: r32(bytes, 36, is_le)?,
            e_phentsize: r16(bytes, 42, is_le)?,
            e_phnum: r16(bytes, 44, is_le)?,
            e_shentsize: r16(bytes, 46, is_le)?,
            e_shnum: r16(bytes, 48, is_le)?,
        })
    }
}

#[allow(clippy::type_complexity)]
fn read_sht_dynamic(
    file: &mut File,
    path: &Path,
    file_len: u64,
    hdr: &ElfHeader,
    is_64: bool,
    is_le: bool,
) -> Result<(Option<(u64, u64)>, Option<(u64, u64)>), StoreError> {
    let min_shdr = if is_64 { 64u16 } else { 40u16 };
    if hdr.e_shoff == 0 || hdr.e_shentsize < min_shdr {
        return Ok((None, None));
    }
    let shnum_u64 = if hdr.e_shnum > 0 {
        u64::from(hdr.e_shnum)
    } else {
        // ELF extended section numbering (SHN_XINDEX): when `e_shnum == 0` and
        // `e_shoff != 0`, the real section count lives in `shdr[0].sh_size`.
        let Some(sh0) = read_bounded_region(
            file,
            path,
            file_len,
            hdr.e_shoff,
            u64::from(hdr.e_shentsize),
            MAX_SHDR_TABLE_BYTES,
        )?
        else {
            return Ok((None, None));
        };
        if r32(&sh0, 4, is_le) != Some(0) {
            return Ok((None, None));
        }
        let sh0_size = if is_64 {
            r64(&sh0, 32, is_le)
        } else {
            r32(&sh0, 20, is_le).map(u64::from)
        };
        match sh0_size {
            Some(n) if n > 0 => n,
            _ => return Ok((None, None)),
        }
    };
    let Some(sh_total) = shnum_u64.checked_mul(u64::from(hdr.e_shentsize)) else {
        return Ok((None, None));
    };
    let Ok(shnum) = usize::try_from(shnum_u64) else {
        return Ok((None, None));
    };
    let Some(sh_buf) = read_bounded_region(
        file,
        path,
        file_len,
        hdr.e_shoff,
        sh_total,
        MAX_SHDR_TABLE_BYTES,
    )?
    else {
        return Ok((None, None));
    };

    let entsz = usize::from(hdr.e_shentsize);
    for i in 0..shnum {
        let Some(off) = i.checked_mul(entsz) else {
            break;
        };
        let Some(sh_type) = off.checked_add(4).and_then(|o| r32(&sh_buf, o, is_le)) else {
            break;
        };
        if sh_type != SHT_DYNAMIC {
            continue;
        }
        let dyn_fields = if is_64 {
            off.checked_add(24)
                .and_then(|o| r64(&sh_buf, o, is_le))
                .zip(off.checked_add(32).and_then(|o| r64(&sh_buf, o, is_le)))
                .zip(off.checked_add(40).and_then(|o| r32(&sh_buf, o, is_le)))
                .map(|((so, ss), link)| (so, ss, link))
        } else {
            off.checked_add(16)
                .and_then(|o| r32(&sh_buf, o, is_le))
                .zip(off.checked_add(20).and_then(|o| r32(&sh_buf, o, is_le)))
                .zip(off.checked_add(24).and_then(|o| r32(&sh_buf, o, is_le)))
                .map(|((so, ss), link)| (u64::from(so), u64::from(ss), link))
        };
        let Some((sh_offset, sh_size, sh_link_u32)) = dyn_fields else {
            return Ok((None, None));
        };
        let mut sh_strtab = None;
        if let Ok(sh_link) = usize::try_from(sh_link_u32)
            && sh_link != 0
            && sh_link < shnum
            && let Some(loff) = sh_link.checked_mul(entsz)
            && loff.checked_add(4).and_then(|o| r32(&sh_buf, o, is_le)) == Some(SHT_STRTAB)
        {
            sh_strtab = if is_64 {
                loff.checked_add(24)
                    .and_then(|o| r64(&sh_buf, o, is_le))
                    .zip(loff.checked_add(32).and_then(|o| r64(&sh_buf, o, is_le)))
            } else {
                loff.checked_add(16)
                    .and_then(|o| r32(&sh_buf, o, is_le))
                    .zip(loff.checked_add(20).and_then(|o| r32(&sh_buf, o, is_le)))
                    .map(|(so, ss)| (u64::from(so), u64::from(ss)))
            };
        }
        return Ok((Some((sh_offset, sh_size)), sh_strtab));
    }
    Ok((None, None))
}

fn read_bounded_region(
    file: &mut File,
    path: &Path,
    file_len: u64,
    off: u64,
    len: u64,
    max_bytes: u64,
) -> Result<Option<Vec<u8>>, StoreError> {
    if len > max_bytes {
        return Ok(None);
    }
    let Some(end) = off.checked_add(len) else {
        return Ok(None);
    };
    if end > file_len {
        return Ok(None);
    }
    if len == 0 {
        return Ok(Some(Vec::new()));
    }
    let Ok(cap) = usize::try_from(len) else {
        return Ok(None);
    };
    let mut buf = vec![0u8; cap];
    read_exact_at(file, path, off, &mut buf)?;
    Ok(Some(buf))
}

fn read_exact_at(file: &mut File, path: &Path, off: u64, buf: &mut [u8]) -> Result<(), StoreError> {
    file.seek(SeekFrom::Start(off))
        .map_err(|source| StoreError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    file.read_exact(buf).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })
}

fn r16(bytes: &[u8], off: usize, is_le: bool) -> Option<u16> {
    let end = off.checked_add(2)?;
    let s: [u8; 2] = bytes.get(off..end)?.try_into().ok()?;
    Some(if is_le {
        u16::from_le_bytes(s)
    } else {
        u16::from_be_bytes(s)
    })
}

fn r32(bytes: &[u8], off: usize, is_le: bool) -> Option<u32> {
    let end = off.checked_add(4)?;
    let s: [u8; 4] = bytes.get(off..end)?.try_into().ok()?;
    Some(if is_le {
        u32::from_le_bytes(s)
    } else {
        u32::from_be_bytes(s)
    })
}

fn r64(bytes: &[u8], off: usize, is_le: bool) -> Option<u64> {
    let end = off.checked_add(8)?;
    let s: [u8; 8] = bytes.get(off..end)?.try_into().ok()?;
    Some(if is_le {
        u64::from_le_bytes(s)
    } else {
        u64::from_be_bytes(s)
    })
}

fn vaddr_to_offset(loads: &[(u64, u64, u64)], vaddr: u64) -> Option<(u64, u64)> {
    for &(pv, po, ps) in loads {
        let Some(pv_end) = pv.checked_add(ps) else {
            continue;
        };
        if vaddr >= pv && vaddr < pv_end {
            let Some(fo) = po.checked_add(vaddr - pv) else {
                continue;
            };
            return Some((fo, pv_end - vaddr));
        }
    }
    None
}

fn is_valid_dynstr_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= MAX_DYNSTR_TOKEN_BYTES
        && s.trim() == s
        && !s.bytes().any(|b| matches!(b, b'\0' | b'\n' | b'\r' | b';'))
}

fn is_valid_soname_or_needed_token(s: &str) -> bool {
    is_valid_dynstr_token(s) && !s.contains(',')
}

fn read_cstr(buf: &[u8], off: usize, max_bytes: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let scan_len = tail.len().min(max_bytes.saturating_add(1));
    let end = tail[..scan_len].iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&tail[..end]).into_owned())
}

fn elf_arch_label(e_machine: u16) -> String {
    match e_machine {
        2 => "SPARC",
        3 => "386",
        4 => "68K",
        8 => "MIPS",
        15 => "PARISC",
        18 => "SPARC32PLUS",
        20 => "PPC",
        21 => "PPC64",
        22 => "S390",
        40 => "ARM",
        42 => "SH",
        43 => "SPARCV9",
        45 => "ARC",
        50 => "IA_64",
        62 => "X86_64",
        93 => "ARC_COMPACT",
        175 => "MCST_ELBRUS",
        183 => "AARCH64",
        195 => "ARC_COMPACT2",
        224 => "AMDGPU",
        243 => "RISCV",
        247 => "BPF",
        258 => "LOONGARCH",
        0x9026 => "ALPHA",
        other => return format!("EM_{other}"),
    }
    .to_owned()
}

fn compute_multilib_category(ei_class: u8, e_machine: u16, e_flags: u32) -> Option<String> {
    let prefix = match e_machine {
        3 | 62 => "x86",
        4 => "m68k",
        40 | 183 => "arm",
        0x9026 => "alpha",
        224 => "amdgpu",
        45 | 93 | 195 | 253 | 255 => "arc",
        247 => "bpf",
        50 => "ia64",
        258 => "loong",
        175 => "e2k",
        8 => "mips",
        15 => "hppa",
        20 | 21 => "ppc",
        243 => "riscv",
        22 => "s390",
        42 => "sh",
        2 | 18 | 43 => "sparc",
        _ => return None,
    };
    let suffix = match prefix {
        "loong" => match e_flags & 0x07 {
            0b001 => "lp64s",
            0b010 => "lp64f",
            0b011 => "lp64d",
            0b101 => "ilp32s",
            0b110 => "ilp32f",
            0b111 => "ilp32d",
            _ => return None,
        },
        "mips" => match e_flags & 0x0000_F000 {
            0x0000_1000 => "o32",
            0x0000_2000 => "o64",
            0x0000_3000 => "eabi32",
            0x0000_4000 => "eabi64",
            _ if (e_flags & 0x0000_0020) != 0 => "n32",
            _ if ei_class == ELFCLASS64 => "n64",
            _ => return None,
        },
        "riscv" => {
            // Match Portage `portage/dep/soname/multilib_category.py:149-174`:
            // require `EF_RISCV_RVC` (0x0001) and accept only soft/double float
            // ABIs (`lp64`/`lp64d`/`ilp32`/`ilp32d`), rejecting `lp64f`/`ilp32f`.
            const EF_RISCV_RVC: u32 = 0x0001;
            const EF_RISCV_FLOAT_ABI_DOUBLE: u32 = 0x0004;
            match (ei_class, e_flags) {
                (ELFCLASS64, EF_RISCV_RVC) => "lp64",
                (ELFCLASS64, x) if x == (EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE) => "lp64d",
                (ELFCLASS32, EF_RISCV_RVC) => "ilp32",
                (ELFCLASS32, x) if x == (EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE) => "ilp32d",
                _ => return None,
            }
        }
        _ if ei_class == ELFCLASS64 => "64",
        _ if ei_class == ELFCLASS32 && e_machine == 62 => "x32",
        _ if ei_class == ELFCLASS32 => "32",
        _ => return None,
    };
    Some(format!("{prefix}_{suffix}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_dynstr_token_rejects_needed_elf_2_delimiters() {
        assert!(is_valid_dynstr_token("libfoo.so.1"));
        assert!(is_valid_dynstr_token("$ORIGIN/../lib64"));
        assert!(is_valid_dynstr_token("/opt/a,b/lib"));
        assert!(!is_valid_dynstr_token(""));
        assert!(!is_valid_dynstr_token("   "));
        assert!(!is_valid_dynstr_token("  -  "));
        assert!(!is_valid_dynstr_token(" libfoo.so"));
        assert!(!is_valid_dynstr_token("libfoo.so "));
        assert!(!is_valid_dynstr_token("libbad.so;injected"));
        assert!(!is_valid_dynstr_token("libbad.so\nX86_64;/evil;;"));
        assert!(!is_valid_dynstr_token("libbad.so\r"));
        assert!(is_valid_soname_or_needed_token("libfoo.so.1"));
        assert!(!is_valid_soname_or_needed_token("liba.so,libb.so"));
    }

    #[test]
    fn read_cstr_requires_nul_within_bound_and_vaddr_skips_overflow() {
        assert_eq!(read_cstr(b"abcd\0", 0, 4).as_deref(), Some("abcd"));
        assert_eq!(read_cstr(b"abcde\0", 0, 4), None);
        assert_eq!(read_cstr(b"nonul", 0, 16), None);
        assert_eq!(read_cstr(b"a\0", 2, 16), None);
        let loads = [(0x1000, u64::MAX - 2, 0x100), (0x1000, 0x200, 0x100)];
        assert_eq!(vaddr_to_offset(&loads, 0x1010), Some((0x210, 0xf0)));
    }

    #[test]
    fn merge13_riscv_multilib_category_matches_portage_e_flags() {
        const EM_RISCV: u16 = 243;
        const EF_RISCV_RVC: u32 = 0x0001;
        const EF_RISCV_FLOAT_ABI_SINGLE: u32 = 0x0002;
        const EF_RISCV_FLOAT_ABI_DOUBLE: u32 = 0x0004;

        assert_eq!(
            compute_multilib_category(ELFCLASS64, EM_RISCV, EF_RISCV_RVC).as_deref(),
            Some("riscv_lp64")
        );
        assert_eq!(
            compute_multilib_category(
                ELFCLASS64,
                EM_RISCV,
                EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE
            )
            .as_deref(),
            Some("riscv_lp64d")
        );
        assert_eq!(
            compute_multilib_category(ELFCLASS32, EM_RISCV, EF_RISCV_RVC).as_deref(),
            Some("riscv_ilp32")
        );
        assert_eq!(
            compute_multilib_category(
                ELFCLASS32,
                EM_RISCV,
                EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_DOUBLE
            )
            .as_deref(),
            Some("riscv_ilp32d")
        );

        // Missing EF_RISCV_RVC or single-float ABI (lp64f/ilp32f) MUST return None.
        for ei_class in [ELFCLASS64, ELFCLASS32] {
            for flags in [
                0,
                EF_RISCV_FLOAT_ABI_SINGLE,
                EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_SINGLE,
                EF_RISCV_FLOAT_ABI_DOUBLE,
                EF_RISCV_RVC | EF_RISCV_FLOAT_ABI_SINGLE | EF_RISCV_FLOAT_ABI_DOUBLE,
            ] {
                assert_eq!(
                    compute_multilib_category(ei_class, EM_RISCV, flags),
                    None,
                    "ei_class={ei_class} flags={flags:#x} must return None"
                );
            }
        }
    }
}
