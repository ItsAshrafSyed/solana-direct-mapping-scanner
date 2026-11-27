//! Minimal, bounds-checked parser for Solana sBPF ELF files.
//!
//! The sBPF version is read from the ELF header `e_flags` field, matching
//! `solana_sbpf::elf::get_sbpf_version` (0 => V0 ... 4 => V4, other => Reserved).

use anyhow::{bail, Result};
use serde::Serialize;

pub const EM_BPF: u16 = 247;
pub const EM_SBPF: u16 = 263;
const SHT_DYNSYM: u32 = 11;

#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct ElfInfo {
    pub size_bytes: usize,
    pub machine: u16,
    pub machine_name: &'static str,
    pub e_flags: u32,
    /// "v0".."v4" or "reserved".
    pub sbpf_version: String,
    /// Only sBPFv0 still has stack frame gaps (solana-sbpf `stack_frame_gaps()`).
    pub has_stack_frame_gaps: bool,
    pub sections: Vec<SectionInfo>,
    /// Undefined dynamic symbols (syscalls resolved by name in sBPF v0-v2).
    pub imported_symbols: Vec<String>,
}

fn u16_at(b: &[u8], o: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?))
}
fn u32_at(b: &[u8], o: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?))
}
fn u64_at(b: &[u8], o: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(o..o + 8)?.try_into().ok()?))
}
fn cstr(b: &[u8], o: usize) -> Option<String> {
    let s = b.get(o..)?;
    let end = s.iter().position(|&c| c == 0)?;
    Some(String::from_utf8_lossy(&s[..end]).into_owned())
}

pub fn sbpf_version_name(e_flags: u32) -> &'static str {
    match e_flags {
        0 => "v0",
        1 => "v1",
        2 => "v2",
        3 => "v3",
        4 => "v4",
        _ => "reserved",
    }
}

pub fn parse(b: &[u8]) -> Result<ElfInfo> {
    if b.len() < 64 || &b[0..4] != b"\x7fELF" {
        bail!("not an ELF file");
    }
    if b[4] != 2 || b[5] != 1 {
        bail!("expected a 64-bit little-endian ELF");
    }
    let machine = u16_at(b, 18).unwrap_or(0);
    let e_flags = u32_at(b, 48).unwrap_or(0);
    let shoff = u64_at(b, 40).unwrap_or(0) as usize;
    let shentsize = u16_at(b, 58).unwrap_or(0) as usize;
    let shnum = u16_at(b, 60).unwrap_or(0) as usize;
    let shstrndx = u16_at(b, 62).unwrap_or(0) as usize;

    struct Sh {
        name: u32,
        ty: u32,
        off: usize,
        size: usize,
        link: u32,
        entsize: usize,
    }
    let mut shs = Vec::new();
    if shentsize >= 64 && shnum < 4096 {
        for i in 0..shnum {
            let o = shoff.saturating_add(i * shentsize);
            let (Some(name), Some(ty), Some(off), Some(size), Some(link), Some(entsize)) = (
                u32_at(b, o),
                u32_at(b, o + 4),
                u64_at(b, o + 24),
                u64_at(b, o + 32),
                u32_at(b, o + 40),
                u64_at(b, o + 56),
            ) else {
                break;
            };
            shs.push(Sh {
                name,
                ty,
                off: off as usize,
                size: size as usize,
                link,
                entsize: entsize as usize,
            });
        }
    }
    let strtab = shs
        .get(shstrndx)
        .and_then(|s| b.get(s.off..s.off.saturating_add(s.size)));
    let sections = shs
        .iter()
        .map(|s| SectionInfo {
            name: strtab
                .and_then(|t| cstr(t, s.name as usize))
                .unwrap_or_default(),
            size: s.size as u64,
        })
        .filter(|s| !s.name.is_empty())
        .collect();

    let mut imported = Vec::new();
    if let Some(ds) = shs.iter().find(|s| s.ty == SHT_DYNSYM) {
        let dynstr = shs
            .get(ds.link as usize)
            .and_then(|s| b.get(s.off..s.off.saturating_add(s.size)));
        let ent = if ds.entsize == 0 { 24 } else { ds.entsize };
        if let (Some(syms), Some(dynstr)) = (b.get(ds.off..ds.off.saturating_add(ds.size)), dynstr)
        {
            for sym in syms.chunks_exact(ent).skip(1) {
                let name_off = u32_at(sym, 0).unwrap_or(0) as usize;
                let shndx = u16_at(sym, 6).unwrap_or(1);
                if shndx == 0 {
                    if let Some(n) = cstr(dynstr, name_off).filter(|n| !n.is_empty()) {
                        imported.push(n);
                    }
                }
            }
        }
    }
    imported.sort();
    imported.dedup();

    Ok(ElfInfo {
        size_bytes: b.len(),
        machine,
        machine_name: match machine {
            EM_BPF => "EM_BPF",
            EM_SBPF => "EM_SBPF",
            _ => "unknown",
        },
        e_flags,
        sbpf_version: sbpf_version_name(e_flags).to_string(),
        has_stack_frame_gaps: e_flags == 0,
        sections,
        imported_symbols: imported,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Build a tiny synthetic ELF64 LE header with the given e_flags and no sections.
    pub fn synthetic_elf(e_flags: u32) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2;
        b[5] = 1;
        b[6] = 1;
        b[18..20].copy_from_slice(&EM_SBPF.to_le_bytes());
        b[48..52].copy_from_slice(&e_flags.to_le_bytes());
        b[52..54].copy_from_slice(&64u16.to_le_bytes());
        b
    }

    #[test]
    fn versions() {
        for (f, v, gaps) in [
            (0, "v0", true),
            (2, "v2", false),
            (3, "v3", false),
            (9, "reserved", false),
        ] {
            let e = parse(&synthetic_elf(f)).unwrap();
            assert_eq!(e.sbpf_version, v);
            assert_eq!(e.has_stack_frame_gaps, gaps);
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"hello").is_err());
        let mut e = synthetic_elf(0);
        e[4] = 1;
        assert!(parse(&e).is_err());
    }
}
