//! Pure-Rust safe ELF32/ELF64 (LE + BE) `PT_DYNAMIC` / `SHT_DYNAMIC` parser
//! and Portage multilib category classifier (`multilib_category.py`).

use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Component, Path, PathBuf};

use super::NeededEntry;
use crate::MergeError;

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

/// Parses one ELF32/ELF64 binary at `path`, returning `Ok(None)` for non-ELF
/// or non-dynamic (`ET_REL` / static) files.
pub fn scan_elf_file(path: &Path, image_rel_path: &str) -> Result<Option<NeededEntry>, MergeError> {
    let mut file = File::open(path).map_err(|source| MergeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    let mut probe = [0u8; 64];
    let n = file.read(&mut probe).map_err(|source| MergeError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if n < 52 || probe[..4] != ELF_MAGIC {
        return Ok(None);
    }
    if !matches!(probe[4], ELFCLASS32 | ELFCLASS64)
        || !matches!(probe[5], ELFDATA2LSB | ELFDATA2MSB)
    {
        return Ok(None);
    }

    let mut bytes = Vec::with_capacity(n);
    bytes.extend_from_slice(&probe[..n]);
    file.read_to_end(&mut bytes)
        .map_err(|source| MergeError::Io {
            path: path.to_path_buf(),
            source,
        })?;
    Ok(parse_elf_bytes(&bytes, image_rel_path))
}

/// Walks `image_dir` and scans all regular ELF files in deterministic path order.
pub fn scan_image_elfs(image_dir: &Path) -> Result<Vec<NeededEntry>, MergeError> {
    let mut out = Vec::new();
    walk_image_elfs(image_dir, image_dir, &mut out)?;
    out.sort_by(|a, b| a.filename.cmp(&b.filename));
    Ok(out)
}

fn walk_image_elfs(root: &Path, dir: &Path, out: &mut Vec<NeededEntry>) -> Result<(), MergeError> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(MergeError::Io {
                path: dir.to_path_buf(),
                source,
            });
        }
    };
    let mut entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
    entries.sort();
    for path in entries {
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.is_dir() {
            walk_image_elfs(root, &path, out)?;
        } else if meta.is_file() {
            let rel = path.strip_prefix(root).unwrap_or(&path).to_string_lossy();
            let img_rel = normalize_rel_path(&rel);
            if let Some(entry) = scan_elf_file(&path, &img_rel)? {
                out.push(entry);
            }
        }
    }
    Ok(())
}

fn parse_elf_bytes(bytes: &[u8], image_rel_path: &str) -> Option<NeededEntry> {
    let is_64 = bytes[4] == ELFCLASS64;
    let is_le = bytes[5] == ELFDATA2LSB;
    if is_64 && bytes.len() < 64 {
        return None;
    }

    let r16 = |off: usize| -> Option<u16> {
        let s: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(if is_le {
            u16::from_le_bytes(s)
        } else {
            u16::from_be_bytes(s)
        })
    };
    let r32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(if is_le {
            u32::from_le_bytes(s)
        } else {
            u32::from_be_bytes(s)
        })
    };
    let r64 = |off: usize| -> Option<u64> {
        let s: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(if is_le {
            u64::from_le_bytes(s)
        } else {
            u64::from_be_bytes(s)
        })
    };

    let e_type = r16(16)?;
    if e_type != ET_EXEC && e_type != ET_DYN {
        return None;
    }
    let e_machine = r16(18)?;
    let (e_phoff, e_shoff, e_flags, e_phentsize, e_phnum, e_shentsize, e_shnum) = if is_64 {
        (
            r64(32)?,
            r64(40)?,
            r32(48)?,
            r16(54)? as usize,
            r16(56)? as usize,
            r16(58)? as usize,
            r16(60)? as usize,
        )
    } else {
        (
            r32(28)? as u64,
            r32(32)? as u64,
            r32(36)?,
            r16(42)? as usize,
            r16(44)? as usize,
            r16(46)? as usize,
            r16(48)? as usize,
        )
    };

    let mut loads: Vec<(u64, u64, u64)> = Vec::new();
    let mut dyn_range: Option<(usize, usize)> = None;
    let mut has_interp = false;
    if e_phoff > 0 && e_phentsize > 0 {
        for i in 0..e_phnum {
            let off = (e_phoff as usize).checked_add(i.checked_mul(e_phentsize)?)?;
            let p_type = r32(off)?;
            let (p_offset, p_vaddr, p_filesz) = if is_64 {
                (r64(off + 8)?, r64(off + 16)?, r64(off + 32)?)
            } else {
                (
                    r32(off + 4)? as u64,
                    r32(off + 8)? as u64,
                    r32(off + 16)? as u64,
                )
            };
            if p_type == PT_LOAD {
                loads.push((p_vaddr, p_offset, p_filesz));
            } else if p_type == PT_DYNAMIC {
                dyn_range = Some((p_offset as usize, p_filesz as usize));
            } else if p_type == PT_INTERP {
                has_interp = true;
            }
        }
    }

    let mut sh_strtab_range: Option<(usize, usize)> = None;
    if e_shoff > 0 && e_shentsize > 0 {
        for i in 0..e_shnum {
            let off = (e_shoff as usize).checked_add(i.checked_mul(e_shentsize)?)?;
            if r32(off + 4)? != SHT_DYNAMIC {
                continue;
            }
            let (sh_offset, sh_size, sh_link) = if is_64 {
                (
                    r64(off + 24)? as usize,
                    r64(off + 32)? as usize,
                    r32(off + 40)? as usize,
                )
            } else {
                (
                    r32(off + 16)? as usize,
                    r32(off + 20)? as usize,
                    r32(off + 24)? as usize,
                )
            };
            if dyn_range.is_none() {
                dyn_range = Some((sh_offset, sh_size));
            }
            if sh_link < e_shnum {
                let loff = (e_shoff as usize).checked_add(sh_link.checked_mul(e_shentsize)?)?;
                let (so, ss) = if is_64 {
                    (r64(loff + 24)? as usize, r64(loff + 32)? as usize)
                } else {
                    (r32(loff + 16)? as usize, r32(loff + 20)? as usize)
                };
                sh_strtab_range = Some((so, ss));
            }
            break;
        }
    }

    let (dyn_off, dyn_sz) = dyn_range?;
    let dyn_slice = bytes.get(dyn_off..dyn_off.checked_add(dyn_sz)?)?;
    let step = if is_64 { 16 } else { 8 };

    let mut strtab_vaddr: Option<u64> = None;
    let mut strtab_sz: Option<usize> = None;
    let mut soname_off: Option<usize> = None;
    let mut needed_offs: Vec<usize> = Vec::new();
    let mut rpath_off: Option<usize> = None;
    let mut runpath_off: Option<usize> = None;
    let mut is_pie = false;

    let mut pos = 0;
    while pos + step <= dyn_slice.len() {
        let abs = dyn_off + pos;
        let (tag, val) = if is_64 {
            (r64(abs)?, r64(abs + 8)?)
        } else {
            (r32(abs)? as u64, r32(abs + 4)? as u64)
        };
        pos += step;
        if tag == DT_NULL {
            break;
        }
        match tag {
            DT_STRTAB => strtab_vaddr = Some(val),
            DT_STRSZ => strtab_sz = Some(val as usize),
            DT_SONAME => soname_off = Some(val as usize),
            DT_NEEDED => needed_offs.push(val as usize),
            DT_RPATH => rpath_off = Some(val as usize),
            DT_RUNPATH => runpath_off = Some(val as usize),
            DT_FLAGS_1 if (val & DF_1_PIE) != 0 => is_pie = true,
            _ => {}
        }
    }

    let strtab: &[u8] = strtab_vaddr
        .and_then(|va| vaddr_to_offset(&loads, va))
        .and_then(|fo| {
            let end = strtab_sz
                .and_then(|sz| fo.checked_add(sz))
                .unwrap_or(bytes.len())
                .min(bytes.len());
            bytes.get(fo..end)
        })
        .or_else(|| {
            let (so, ss) = sh_strtab_range?;
            bytes.get(so..so.checked_add(ss)?.min(bytes.len()))
        })
        .unwrap_or(&[]);

    let filename = normalize_rel_path(image_rel_path);
    // Portage `misc-functions.sh:227` (bug #715162): infer implicit `soname = basename`
    // for non-PIE `ET_DYN` shared objects lacking an explicit `DT_SONAME`.
    let soname = match soname_off.and_then(|o| read_cstr(strtab, o)) {
        Some(s) if !s.is_empty() => s,
        _ if e_type == ET_DYN && !has_interp && !is_pie => Path::new(&filename)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or_default()
            .to_owned(),
        _ => String::new(),
    };
    let needed = needed_offs
        .into_iter()
        .filter_map(|o| read_cstr(strtab, o))
        .filter(|s| !s.is_empty())
        .collect();
    let rpath_str = runpath_off
        .or(rpath_off)
        .and_then(|o| read_cstr(strtab, o))
        .unwrap_or_default();
    let runpaths = rpath_str
        .split(':')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();

    Some(NeededEntry {
        arch: elf_arch_label(e_machine),
        filename,
        soname,
        runpaths,
        needed,
        multilib_category: compute_multilib_category(bytes[4], e_machine, e_flags),
    })
}

fn vaddr_to_offset(loads: &[(u64, u64, u64)], vaddr: u64) -> Option<usize> {
    for &(pv, po, ps) in loads {
        if vaddr >= pv && vaddr < pv.saturating_add(ps) {
            return usize::try_from(po.checked_add(vaddr - pv)?).ok();
        }
    }
    None
}

fn read_cstr(buf: &[u8], off: usize) -> Option<String> {
    let tail = buf.get(off..)?;
    let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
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
        "riscv" => match (ei_class, e_flags & 0x0007) {
            (ELFCLASS64, 0x0001) | (ELFCLASS64, 0x0000) => "lp64",
            (ELFCLASS64, 0x0005) | (ELFCLASS64, 0x0004) => "lp64d",
            (ELFCLASS32, 0x0001) | (ELFCLASS32, 0x0000) => "ilp32",
            (ELFCLASS32, 0x0005) | (ELFCLASS32, 0x0004) => "ilp32d",
            _ => return None,
        },
        _ if ei_class == ELFCLASS64 => "64",
        _ if ei_class == ELFCLASS32 && e_machine == 62 => "x32",
        _ if ei_class == ELFCLASS32 => "32",
        _ => return None,
    };
    Some(format!("{prefix}_{suffix}"))
}

pub(super) fn approx_multilib_category(arch: &str) -> &str {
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

pub(super) fn normalize_rel_path(raw: &str) -> String {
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
