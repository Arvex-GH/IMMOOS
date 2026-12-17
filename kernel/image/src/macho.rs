//! Mach-O loader view, thin and universal.
//!
//! This is the macOS side of MOOS: `MH_EXECUTE` and `MH_DYLIB` images, `LC_SEGMENT_64`
//! protection, `LC_MAIN`/`LC_UNIXTHREAD` entry points, `LC_LOAD_DYLIB` closure, and the
//! dyld rebase opcode stream decoded into concrete relocations. Chained fixups
//! (`LC_DYLD_CHAINED_FIXUPS`) are recognised but not yet walked; the note says so
//! instead of pretending.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::{
    read_cstr, read_u32, read_u64, Arch, Dependency, DepKind, Format, Image, ImageError,
    ImageKind, Perm, Reloc, RelocKind, Segment,
};

const LC_SEGMENT_64: u32 = 0x19;
const LC_SYMTAB: u32 = 0x02;
const LC_UNIXTHREAD: u32 = 0x05;
const LC_LOAD_DYLIB: u32 = 0x0C;
const LC_ID_DYLIB: u32 = 0x0D;
const LC_LOAD_DYLINKER: u32 = 0x0E;
const LC_CODE_SIGNATURE: u32 = 0x1D;
const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_VERSION_MIN_MACOSX: u32 = 0x24;
const LC_MAIN: u32 = 0x8000_0028;
const LC_BUILD_VERSION: u32 = 0x32;
const LC_DYLD_CHAINED_FIXUPS: u32 = 0x8000_0034;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001F;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;

const VM_PROT_READ: u32 = 1;
const VM_PROT_WRITE: u32 = 2;
const VM_PROT_EXECUTE: u32 = 4;

pub fn parse(b: &[u8]) -> Result<Image, ImageError> {
    let magic = read_u32(b, 0)?;
    match magic {
        0xCAFE_BABE => parse_fat(b, false),
        0xCAFE_BABF => parse_fat(b, true),
        0xFEED_FACF => parse_thin(b),
        0xFEED_FACE => Err(ImageError::Unsupported("Mach-O 32-bit")),
        0xCEFA_EDFE | 0xCFFA_EDFE => Err(ImageError::Unsupported("big-endian Mach-O")),
        _ => Err(ImageError::BadMagic),
    }
}

fn parse_fat(b: &[u8], is64: bool) -> Result<Image, ImageError> {
    let n = read_u32(b, 4)? as usize;
    let entry_size = if is64 { 32 } else { 20 };
    let mut names: Vec<String> = Vec::new();
    let mut first: Option<(usize, usize)> = None;
    for i in 0..n.min(64) {
        let at = 8 + i * entry_size;
        if at + entry_size > b.len() {
            return Err(ImageError::Truncated);
        }
        let cputype = read_u32(b, at)?;
        let name = match cputype {
            0x0100_0007 => "x86_64",
            0x0100_000C => "arm64",
            0x07 => "i386",
            0x0C => "arm",
            _ => "unknown",
        };
        names.push(name.to_string());
        let (off, size) = if is64 {
            (read_u64(b, at + 8)? as usize, read_u64(b, at + 16)? as usize)
        } else {
            (read_u32(b, at + 8)? as usize, read_u32(b, at + 12)? as usize)
        };
        if first.is_none() {
            first = Some((off, size));
        }
    }
    let (off, size) = first.ok_or(ImageError::Malformed("empty universal binary"))?;
    if off + size > b.len() {
        return Err(ImageError::Truncated);
    }
    let mut image = parse_thin(&b[off..off + size])?;
    image.note(alloc::format!("universal: {}", names.join(", ")));
    Ok(image)
}

fn parse_thin(b: &[u8]) -> Result<Image, ImageError> {
    if b.len() < 32 {
        return Err(ImageError::Truncated);
    }
    let cputype = read_u32(b, 4)?;
    let filetype = read_u32(b, 12)?;
    let ncmds = read_u32(b, 16)? as usize;
    let arch = match cputype {
        0x0100_0007 => Arch::X86_64,
        0x0100_000C => Arch::Aarch64,
        0x07 => Arch::X86,
        0x0C => Arch::Arm,
        _ => Arch::Unknown,
    };

    let mut raw_segments: Vec<(String, u64, u64, u64, u64, u32)> = Vec::new();
    let mut dylibs: Vec<(String, DepKind)> = Vec::new();
    let mut entry_off: Option<u64> = None;
    let mut entry_abs: Option<u64> = None;
    let mut has_signature = false;
    let mut rebase: Option<(usize, usize)> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut nsyms = 0u32;

    let mut at = 32usize;
    for _ in 0..ncmds.min(4096) {
        if at + 8 > b.len() {
            return Err(ImageError::Truncated);
        }
        let cmd = read_u32(b, at)?;
        let cmdsize = read_u32(b, at + 4)? as usize;
        if cmdsize < 8 || at + cmdsize > b.len() {
            return Err(ImageError::Malformed("load command size"));
        }
        match cmd {
            LC_SEGMENT_64 => {
                let mut name = String::new();
                for &c in &b[at + 8..at + 24] {
                    if c == 0 {
                        break;
                    }
                    name.push(c as char);
                }
                let vmaddr = read_u64(b, at + 24)?;
                let vmsize = read_u64(b, at + 32)?;
                let fileoff = read_u64(b, at + 40)?;
                let filesize = read_u64(b, at + 48)?;
                let initprot = read_u32(b, at + 60)?;
                raw_segments.push((name, vmaddr, vmsize, fileoff, filesize, initprot));
            }
            LC_MAIN => {
                entry_off = Some(read_u64(b, at + 8)?);
            }
            LC_UNIXTHREAD => {
                let flavor = read_u32(b, at + 8)?;
                let state = at + 16;
                match (arch, flavor) {
                    (Arch::X86_64, 4) => entry_abs = Some(read_u64(b, state + 16 * 8)?),
                    (Arch::Aarch64, 6) => entry_abs = Some(read_u64(b, state + 32 * 8)?),
                    _ => notes.push("entry in LC_UNIXTHREAD of unknown flavour".to_string()),
                }
            }
            LC_LOAD_DYLIB | LC_LOAD_WEAK_DYLIB | LC_REEXPORT_DYLIB | LC_LOAD_UPWARD_DYLIB => {
                let name_off = read_u32(b, at + 8)? as usize;
                let name = read_cstr(b, at + name_off)?;
                let kind = if name.starts_with("/System/Library/Frameworks") {
                    DepKind::Framework
                } else {
                    DepKind::Library
                };
                dylibs.push((name, kind));
            }
            LC_ID_DYLIB => {
                let name_off = read_u32(b, at + 8)? as usize;
                if let Ok(n) = read_cstr(b, at + name_off) {
                    notes.push(alloc::format!("install-name {n}"));
                }
            }
            LC_LOAD_DYLINKER => {
                let name_off = read_u32(b, at + 8)? as usize;
                if let Ok(n) = read_cstr(b, at + name_off) {
                    dylibs.insert(0, (n, DepKind::Interpreter));
                }
            }
            LC_DYLD_INFO | LC_DYLD_INFO_ONLY => {
                let off = read_u32(b, at + 8)? as usize;
                let size = read_u32(b, at + 12)? as usize;
                if size > 0 {
                    rebase = Some((off, size));
                }
                let bind_size = read_u32(b, at + 20)?;
                if bind_size > 0 {
                    notes.push("dyld bind opcodes present".to_string());
                }
            }
            LC_DYLD_CHAINED_FIXUPS => notes.push("chained fixups (not decoded yet)".to_string()),
            LC_CODE_SIGNATURE => has_signature = true,
            LC_SYMTAB => {
                nsyms = read_u32(b, at + 12)?;
            }
            LC_BUILD_VERSION => {
                let platform = read_u32(b, at + 8)?;
                let minos = read_u32(b, at + 12)?;
                notes.push(alloc::format!(
                    "platform {} minos {}.{}",
                    match platform {
                        1 => "macos",
                        2 => "ios",
                        3 => "tvos",
                        4 => "watchos",
                        _ => "?",
                    },
                    minos >> 16,
                    (minos >> 8) & 0xff
                ));
            }
            LC_VERSION_MIN_MACOSX => {
                let v = read_u32(b, at + 8)?;
                notes.push(alloc::format!("minos {}.{}", v >> 16, (v >> 8) & 0xff));
            }
            _ => {}
        }
        at += cmdsize;
    }

    if raw_segments.is_empty() {
        return Err(ImageError::Malformed("no segments"));
    }

    // __PAGEZERO is a guard hole, not a mapping.
    let mut pagezero = 0u64;
    let mut segments = Vec::new();
    let mut base = u64::MAX;
    for (name, vmaddr, vmsize, fileoff, filesize, prot) in &raw_segments {
        if name == "__PAGEZERO" {
            pagezero = *vmsize;
            continue;
        }
        base = base.min(*vmaddr);
        segments.push(Segment {
            name: Some(name.clone()),
            vaddr: *vmaddr,
            mem_size: *vmsize,
            file_off: *fileoff,
            file_size: *filesize,
            perm: Perm {
                read: prot & VM_PROT_READ != 0,
                write: prot & VM_PROT_WRITE != 0,
                exec: prot & VM_PROT_EXECUTE != 0,
            },
        });
    }
    if segments.is_empty() {
        return Err(ImageError::Malformed("only __PAGEZERO present"));
    }

    let entry = if let Some(off) = entry_off {
        base.wrapping_add(off)
    } else if let Some(abs) = entry_abs {
        abs
    } else {
        0
    };

    let mut image = Image {
        format: Format::MachO,
        arch,
        kind: match filetype {
            1 => ImageKind::Object,
            2 => ImageKind::Executable,
            6 => ImageKind::SharedLibrary,
            8 => ImageKind::SharedLibrary,
            11 => ImageKind::Driver,
            _ => ImageKind::Unknown,
        },
        base,
        entry,
        segments,
        deps: dylibs
            .into_iter()
            .map(|(name, kind)| Dependency { name, kind })
            .collect(),
        imports: Vec::new(),
        exports: Vec::new(),
        relocs: Vec::new(),
        tls: None,
        page_align: 0x4000,
        has_signature,
        notes,
    };
    if pagezero != 0 {
        image.note(alloc::format!("__PAGEZERO {pagezero:#x}"));
    }
    if nsyms == 0 {
        image.note("stripped");
    }
    if let Some((off, size)) = rebase {
        let seg_vmaddr: Vec<u64> = raw_segments
            .iter()
            .map(|(_, vmaddr, _, _, _, _)| *vmaddr)
            .collect();
        match decode_rebase(b, off, size, &seg_vmaddr, image.base) {
            Ok(relocs) => image.relocs = relocs,
            Err(_) => image.note("rebase opcodes malformed"),
        }
    }
    Ok(image)
}

/// Interprets the dyld rebase opcode stream into concrete pointer fixups.
fn decode_rebase(
    b: &[u8],
    off: usize,
    size: usize,
    segments: &[u64],
    base: u64,
) -> Result<Vec<Reloc>, ImageError> {
    let blob = b.get(off..off + size).ok_or(ImageError::Truncated)?;
    let ptr = 8u64;
    let mut out = Vec::new();
    let mut addr = 0u64;
    let mut i = 0usize;

    fn uleb(blob: &[u8], i: &mut usize) -> Result<u64, ImageError> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            let byte = *blob.get(*i).ok_or(ImageError::Truncated)?;
            *i += 1;
            result |= ((byte & 0x7f) as u64) << shift;
            if byte & 0x80 == 0 {
                return Ok(result);
            }
            shift += 7;
            if shift > 63 {
                return Err(ImageError::Malformed("uleb"));
            }
        }
    }

    while i < blob.len() {
        let byte = blob[i];
        i += 1;
        let op = byte & 0xF0;
        let imm = (byte & 0x0F) as u64;
        match op {
            0x00 => break,
            0x10 => {}
            0x20 => {
                let seg = imm as usize;
                let delta = uleb(blob, &mut i)?;
                addr = *segments.get(seg).ok_or(ImageError::Malformed("rebase segment"))? + delta;
            }
            0x30 => addr = addr.wrapping_add(uleb(blob, &mut i)?),
            0x40 => addr = addr.wrapping_add(imm * ptr),
            0x50 => {
                for _ in 0..imm {
                    out.push(Reloc { offset: addr.wrapping_sub(base), kind: RelocKind::Rebase, addend: 0, symbol: None });
                    addr += ptr;
                }
            }
            0x60 => {
                let n = uleb(blob, &mut i)?;
                for _ in 0..n {
                    out.push(Reloc { offset: addr.wrapping_sub(base), kind: RelocKind::Rebase, addend: 0, symbol: None });
                    addr += ptr;
                }
            }
            0x70 => {
                out.push(Reloc { offset: addr.wrapping_sub(base), kind: RelocKind::Rebase, addend: 0, symbol: None });
                let skip = uleb(blob, &mut i)?;
                addr = addr.wrapping_add(ptr).wrapping_add(skip);
            }
            0x80 => {
                let n = uleb(blob, &mut i)?;
                let skip = uleb(blob, &mut i)?;
                for _ in 0..n {
                    out.push(Reloc { offset: addr.wrapping_sub(base), kind: RelocKind::Rebase, addend: 0, symbol: None });
                    addr = addr.wrapping_add(ptr).wrapping_add(skip);
                }
            }
            _ => return Err(ImageError::Malformed("rebase opcode")),
        }
        if out.len() > 1_000_000 {
            return Err(ImageError::Malformed("rebase explosion"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth;

    #[test]
    fn parses_synthetic_macho() {
        let img = parse(&synth::minimal_macho()).expect("parse");
        assert_eq!(img.format, Format::MachO);
        assert_eq!(img.arch, Arch::X86_64);
        assert_eq!(img.kind, ImageKind::Executable);
        assert_eq!(img.base, 0x1_0000_0000);
        assert_eq!(img.entry, 0x1_0000_0200);
        assert_eq!(img.segments.len(), 2);
        assert_eq!(img.segments[0].name.as_deref(), Some("__TEXT"));
        assert_eq!(img.segments[0].perm, Perm::RX);
        assert_eq!(img.segments[1].perm, Perm::RW);
        assert_eq!(img.deps.len(), 1);
        assert_eq!(img.deps[0].name, "/usr/lib/libSystem.B.dylib");
        // One rebase at __TEXT + 0x300.
        assert_eq!(img.relocs.len(), 1);
        assert_eq!(img.relocs[0].offset, 0x300);
        assert_eq!(img.relocs[0].kind, RelocKind::Rebase);
    }

    #[test]
    fn rejects_macho32() {
        let mut b = synth::minimal_macho();
        b[0..4].copy_from_slice(&0xFEED_FACEu32.to_le_bytes());
        assert!(matches!(parse(&b), Err(ImageError::Unsupported(_))));
    }
}
