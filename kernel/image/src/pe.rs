//! PE32/PE32+ loader view.
//!
//! This is the Windows side of MOOS. It understands COFF headers, both optional
//! header flavours, section permissions, the import/export tables (including delay
//! loads and ordinal imports), base relocations, the TLS directory, and the
//! signature/CLR directories that decide whether an image is a managed assembly or a
//! signed driver.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    read_cstr, read_u16, read_u32, read_u64, Arch, Dependency, DepKind, Export, Format,
    Image, ImageError, ImageKind, Import, Perm, Reloc, RelocKind, Segment, TlsInfo,
};

const SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const SCN_MEM_READ: u32 = 0x4000_0000;
const SCN_MEM_WRITE: u32 = 0x8000_0000;

const COFF_DLL: u16 = 0x2000;
const COFF_EXECUTABLE: u16 = 0x0002;

const DIR_EXPORT: usize = 0;
const DIR_IMPORT: usize = 1;
const DIR_SECURITY: usize = 4;
const DIR_BASERELOC: usize = 5;
const DIR_TLS: usize = 9;
const DIR_DELAY_IMPORT: usize = 13;
const DIR_CLR: usize = 14;

#[derive(Clone, Debug)]
struct Section {
    name: String,
    va: u32,
    vsize: u32,
    raw_off: u32,
    raw_size: u32,
    chars: u32,
}

impl Section {
    fn span(&self) -> u64 {
        self.vsize.max(self.raw_size) as u64
    }
}

pub fn parse(b: &[u8]) -> Result<Image, ImageError> {
    if b.len() < 0x40 || &b[0..2] != b"MZ" {
        return Err(ImageError::BadMagic);
    }
    let lfanew = read_u32(b, 0x3C)? as usize;
    if b.len() < lfanew + 24 || &b[lfanew..lfanew + 4] != b"PE\0\0" {
        return Err(ImageError::Unsupported("DOS/MZ image with no PE header"));
    }
    let coff = lfanew + 4;
    let machine = read_u16(b, coff)?;
    let nsections = read_u16(b, coff + 2)? as usize;
    let nsyms = read_u32(b, coff + 8)?;
    let size_opt = read_u16(b, coff + 16)? as usize;
    let characteristics = read_u16(b, coff + 18)?;

    let arch = match machine {
        0x8664 => Arch::X86_64,
        0xAA64 => Arch::Aarch64,
        0x014C => Arch::X86,
        0x01C4 => Arch::Arm,
        _ => Arch::Unknown,
    };

    let opt = coff + 20;
    if size_opt < 0x60 {
        return Err(ImageError::Malformed("optional header too small"));
    }
    let magic = read_u16(b, opt)?;
    let pe32plus = match magic {
        0x20B => true,
        0x10B => false,
        _ => return Err(ImageError::Malformed("optional header magic")),
    };

    let entry_rva = read_u32(b, opt + 16)?;
    let (image_base, dd_off) = if pe32plus {
        (read_u64(b, opt + 24)?, opt + 112)
    } else {
        (read_u32(b, opt + 28)? as u64, opt + 96)
    };
    let section_align = read_u32(b, opt + 32)?.max(0x1000) as u64;
    let file_align = read_u32(b, opt + 36)?.max(1);
    let size_of_image = read_u32(b, opt + 56)?;
    let subsystem = read_u16(b, opt + 68)?;
    let dll_characteristics = read_u16(b, opt + 70)?;
    let nrva = if pe32plus { read_u32(b, opt + 108)? } else { read_u32(b, opt + 92)? } as usize;

    let mut dirs = [(0u32, 0u32); 16];
    for (i, slot) in dirs.iter_mut().enumerate() {
        if i >= nrva || i >= 16 {
            break;
        }
        let off = dd_off + i * 8;
        *slot = (read_u32(b, off)?, read_u32(b, off + 4)?);
    }

    // Sections.
    let sec_off = opt + size_opt;
    let mut sections = Vec::with_capacity(nsections);
    for i in 0..nsections {
        let off = sec_off + i * 40;
        if off + 40 > b.len() {
            return Err(ImageError::Truncated);
        }
        let mut name = String::new();
        for &c in &b[off..off + 8] {
            if c == 0 {
                break;
            }
            name.push(c as char);
        }
        sections.push(Section {
            name,
            vsize: read_u32(b, off + 8)?,
            va: read_u32(b, off + 12)?,
            raw_size: read_u32(b, off + 16)?,
            raw_off: read_u32(b, off + 20)?,
            chars: read_u32(b, off + 36)?,
        });
    }

    let rva_to_off = |rva: u32| -> Option<usize> {
        for s in &sections {
            let start = s.va;
            let end = s.va.saturating_add(s.vsize.max(s.raw_size));
            if rva >= start && rva < end {
                let delta = rva - start;
                if delta >= s.raw_size {
                    return None; // zero-filled tail of the section
                }
                return Some((s.raw_off + delta) as usize);
            }
        }
        if (rva as usize) < b.len() {
            Some(rva as usize)
        } else {
            None
        }
    };
    let rva_str = |rva: u32| -> String {
        rva_to_off(rva).and_then(|off| read_cstr(b, off).ok()).unwrap_or_default()
    };

    let mut image = Image {
        format: Format::Pe,
        arch,
        kind: ImageKind::Unknown,
        base: image_base,
        entry: image_base.wrapping_add(entry_rva as u64),
        segments: sections
            .iter()
            .map(|s| Segment {
                name: Some(s.name.clone()),
                vaddr: image_base + s.va as u64,
                mem_size: s.span(),
                file_off: s.raw_off as u64,
                file_size: s.raw_size as u64,
                perm: Perm {
                    read: s.chars & SCN_MEM_READ != 0,
                    write: s.chars & SCN_MEM_WRITE != 0,
                    exec: s.chars & SCN_MEM_EXECUTE != 0,
                },
            })
            .collect(),
        deps: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        relocs: Vec::new(),
        tls: None,
        page_align: section_align,
        has_signature: dirs[DIR_SECURITY].1 != 0,
        notes: Vec::new(),
    };

    image.note(if pe32plus { "PE32+" } else { "PE32" });
    image.note(alloc::format!(
        "subsystem: {}",
        match subsystem {
            1 => "native",
            2 => "windows-gui",
            3 => "windows-console",
            9 => "windows-ce",
            10 => "efi-application",
            11 => "efi-boot-driver",
            12 => "efi-runtime-driver",
            _ => "unknown",
        }
    ));
    let mut flags: Vec<&str> = Vec::new();
    if dll_characteristics & 0x20 != 0 {
        flags.push("HIGH_ENTROPY_VA");
    }
    if dll_characteristics & 0x40 != 0 {
        flags.push("ASLR");
    }
    if dll_characteristics & 0x100 != 0 {
        flags.push("DEP");
    }
    if dll_characteristics & 0x4000 != 0 {
        flags.push("CFG");
    }
    if !flags.is_empty() {
        image.note(flags.join(" ") + " ");
    }
    image.note(alloc::format!("section-align {section_align:#x} file-align {file_align:#x}"));
    image.note(alloc::format!("size-of-image {size_of_image:#x}"));
    if nsyms == 0 {
        image.note("stripped");
    }
    if dirs[DIR_CLR].0 != 0 {
        image.note("managed (.NET CLR header present)");
    }
    if image.has_signature {
        image.note("authenticode signature present");
    }

    image.kind = if characteristics & COFF_DLL != 0 {
        if subsystem == 1 { ImageKind::Driver } else { ImageKind::SharedLibrary }
    } else if subsystem == 1 {
        ImageKind::Driver
    } else if characteristics & COFF_EXECUTABLE != 0 {
        ImageKind::Executable
    } else {
        ImageKind::Unknown
    };

    // Imports.
    let (imp_rva, _) = dirs[DIR_IMPORT];
    if imp_rva != 0 {
        let mut i = 0usize;
        loop {
            let at = match rva_to_off(imp_rva.saturating_add((i * 20) as u32)) {
                Some(o) => o,
                None => break,
            };
            if at + 20 > b.len() {
                break;
            }
            let original_thunk = read_u32(b, at)?;
            let name_rva = read_u32(b, at + 12)?;
            let first_thunk = read_u32(b, at + 16)?;
            if name_rva == 0 && first_thunk == 0 {
                break;
            }
            let library = rva_str(name_rva);
            let thunk_rva = if original_thunk != 0 { original_thunk } else { first_thunk };
            let entry_size = if pe32plus { 8 } else { 4 };
            let mut t = 0usize;
            loop {
                let Some(toff) = rva_to_off(thunk_rva.saturating_add((t * entry_size) as u32)) else { break };
                if toff + entry_size > b.len() {
                    break;
                }
                let value = if pe32plus { read_u64(b, toff)? } else { read_u32(b, toff)? as u64 };
                if value == 0 {
                    break;
                }
                let is_ordinal = if pe32plus { value >> 63 != 0 } else { value >> 31 != 0 };
                if is_ordinal {
                    image.imports.push(Import {
                        library: library.clone(),
                        name: None,
                        ordinal: Some((value & 0xffff) as u16),
                    });
                } else {
                    let hint_name = rva_to_off((value & 0x7fff_ffff) as u32);
                    let name = hint_name.and_then(|o| read_cstr(b, o + 2).ok());
                    image.imports.push(Import {
                        library: library.clone(),
                        name,
                        ordinal: None,
                    });
                }
                t += 1;
                if t > 65_536 {
                    break;
                }
            }
            i += 1;
            if i > 4096 {
                break;
            }
        }
    }

    // Delay-load imports, 32-byte descriptors; attribute bit 0 selects RVA vs VA.
    if dirs[DIR_DELAY_IMPORT].0 != 0 {
        let mut i = 0usize;
        loop {
            let Some(at) = rva_to_off(dirs[DIR_DELAY_IMPORT].0.saturating_add((i * 32) as u32)) else { break };
            if at + 32 > b.len() {
                break;
            }
            let attrs = read_u32(b, at)?;
            let name_field = read_u32(b, at + 4)?;
            if name_field == 0 {
                break;
            }
            let name_rva = if attrs & 1 != 0 {
                name_field
            } else {
                name_field.wrapping_sub(image_base as u32)
            };
            let name = rva_str(name_rva);
            if !name.is_empty() {
                image.deps.push(Dependency { name, kind: DepKind::DelayLoad });
            }
            i += 1;
            if i > 1024 {
                break;
            }
        }
    }

    // Exports.
    if dirs[DIR_EXPORT].0 != 0 {
        if let Some(at) = rva_to_off(dirs[DIR_EXPORT].0) {
            if at + 40 <= b.len() {
                let ordinal_base = read_u32(b, at + 16)?;
                let nfuncs = read_u32(b, at + 20)?;
                let nnames = read_u32(b, at + 24)?;
                let funcs_rva = read_u32(b, at + 28)?;
                let names_rva = read_u32(b, at + 32)?;
                let ords_rva = read_u32(b, at + 36)?;
                let module_name = rva_str(read_u32(b, at + 12)?);
                if !module_name.is_empty() {
                    image.note(alloc::format!("export module {module_name}"));
                }
                let dir_span = (dirs[DIR_EXPORT].0, dirs[DIR_EXPORT].0.saturating_add(dirs[DIR_EXPORT].1));
                for i in 0..nnames.min(65536) {
                    let Some(name_at) = rva_to_off(names_rva.saturating_add(i * 4)) else { break };
                    let Some(ord_at) = rva_to_off(ords_rva.saturating_add(i * 2)) else { break };
                    let name_rva = read_u32(b, name_at)?;
                    let ord = read_u16(b, ord_at)? as u32;
                    if ord >= nfuncs {
                        continue;
                    }
                    let Some(func_at) = rva_to_off(funcs_rva.saturating_add(ord * 4)) else { continue };
                    let func_rva = read_u32(b, func_at)?;
                    let forwarded = if func_rva >= dir_span.0 && func_rva < dir_span.1 {
                        Some(rva_str(func_rva))
                    } else {
                        None
                    };
                    image.exports.push(Export {
                        name: Some(rva_str(name_rva)),
                        address: image_base.wrapping_add(func_rva as u64),
                        forwarded_to: forwarded,
                    });
                }
                if nnames == 0 && nfuncs > 0 {
                    image.note(alloc::format!("ordinal-only export table ({nfuncs} entries, base {ordinal_base})"));
                }
            }
        }
    }

    // Base relocations.
    if dirs[DIR_BASERELOC].0 != 0 {
        let start = dirs[DIR_BASERELOC].0;
        let size = dirs[DIR_BASERELOC].1;
        let mut consumed = 0u32;
        while consumed + 8 <= size {
            let Some(block_at) = rva_to_off(start.saturating_add(consumed)) else { break };
            if block_at + 8 > b.len() {
                break;
            }
            let page = read_u32(b, block_at)?;
            let block_size = read_u32(b, block_at + 4)?;
            if block_size < 8 {
                break;
            }
            let entries = (block_size - 8) / 2;
            for e in 0..entries {
                let at = block_at + 8 + (e as usize) * 2;
                if at + 2 > b.len() {
                    break;
                }
                let raw = read_u16(b, at)?;
                let kind = match raw >> 12 {
                    0 => RelocKind::None,
                    3 => RelocKind::HighLow,
                    10 => RelocKind::Dir64,
                    _ => RelocKind::None,
                };
                if kind != RelocKind::None {
                    image.relocs.push(Reloc {
                        offset: (page as u64) + (raw & 0x0fff) as u64,
                        kind,
                        addend: 0,
                        symbol: None,
                    });
                }
            }
            consumed = consumed.saturating_add(block_size);
        }
    }

    // TLS directory (VA-based fields).
    if dirs[DIR_TLS].0 != 0 {
        if let Some(at) = rva_to_off(dirs[DIR_TLS].0) {
            if at + 40 <= b.len() {
                let start_va = read_u64(b, at)?;
                let end_va = read_u64(b, at + 8)?;
                let index_va = read_u64(b, at + 16)?;
                let callbacks_va = read_u64(b, at + 24)?;
                let zero_fill = read_u32(b, at + 32)?;
                let chars = read_u32(b, at + 36)?;
                let raw_size = end_va.saturating_sub(start_va);
                image.tls = Some(TlsInfo {
                    raw_size,
                    zero_fill: zero_fill as u64,
                    alignment: 1u64 << ((chars >> 20) & 0xF).min(6),
                    index_addr: index_va.wrapping_sub(image_base),
                    callback_addr: callbacks_va.wrapping_sub(image_base),
                });
            }
        }
    }

    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth;

    #[test]
    fn parses_synthetic_pe32_plus() {
        let img = parse(&synth::minimal_pe()).expect("parse");
        assert_eq!(img.format, Format::Pe);
        assert_eq!(img.arch, Arch::X86_64);
        assert_eq!(img.kind, ImageKind::Executable);
        assert_eq!(img.base, 0x1_4000_0000);
        assert_eq!(img.entry, 0x1_4000_1000);
        assert_eq!(img.segments.len(), 3);
        assert_eq!(img.segments[0].name.as_deref(), Some(".text"));
        assert_eq!(img.segments[0].perm, Perm::RX);
        assert_eq!(img.segments[1].perm, Perm::R);
        assert_eq!(img.relocs.len(), 2);
        assert!(img.relocs.iter().any(|r| r.kind == RelocKind::Dir64));
        assert!(img.relocs.iter().any(|r| r.kind == RelocKind::HighLow));
        let import = img.imports.first().expect("import");
        assert_eq!(import.library, "KERNEL32.dll");
        assert_eq!(import.name.as_deref(), Some("ExitProcess"));
        let tls = img.tls.as_ref().expect("tls");
        assert_eq!(tls.raw_size, 0x10);
        assert_eq!(tls.zero_fill, 0x20);
        assert!(img.notes.iter().any(|n| n.contains("windows-console")));
        assert!(img.notes.iter().any(|n| n.contains("ASLR")));
    }

    #[test]
    fn rejects_dos_only() {
        let mut b = alloc::vec![0u8; 0x80];
        b[0] = b'M';
        b[1] = b'Z';
        assert!(matches!(parse(&b), Err(ImageError::Unsupported(_))));
    }
}
