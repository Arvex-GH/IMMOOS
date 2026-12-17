//! ELF64 loader view (System V gABI + the glibc-relevant `PT_*`/`DT_*` subset).
//!
//! This is the Debian side of MOOS: `ld-linux-x86-64.so.2`, glibc, `ET_DYN` PIE
//! executables, and shared objects are understood completely enough to build a load
//! plan — segments with permissions, interpreter, `DT_NEEDED` closure, `RELA`/`JMPREL`
//! relocations, dynamic symbol table, and the TLS image.

use alloc::string::String;
use alloc::vec::Vec;

use crate::{
    align_down, read_cstr, read_u16, read_u32, read_u64, Arch, Dependency, DepKind, Export,
    Format, Image, ImageError, ImageKind, Import, Perm, Reloc, RelocKind, Segment, TlsInfo,
};

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const PT_INTERP: u32 = 3;
const PT_TLS: u32 = 7;
const PT_GNU_STACK: u32 = 0x6474_e551;

const SHT_DYNSYM: u32 = 11;

const DT_NULL: u64 = 0;
const DT_NEEDED: u64 = 1;
const DT_PLTRELSZ: u64 = 2;
const DT_STRTAB: u64 = 5;
const DT_RELA: u64 = 7;
const DT_RELASZ: u64 = 8;
const DT_SONAME: u64 = 14;
const DT_RPATH: u64 = 15;
const DT_TEXTREL: u64 = 22;
const DT_JMPREL: u64 = 23;
const DT_PLTREL: u64 = 20;
const DT_RUNPATH: u64 = 29;
const DT_FLAGS: u64 = 30;
const DT_RELACOUNT: u64 = 0x6fff_fff9;

const DF_BIND_NOW: u64 = 0x8;

#[derive(Clone, Copy)]
struct Phdr {
    p_type: u32,
    flags: u32,
    off: u64,
    vaddr: u64,
    filesz: u64,
    memsz: u64,
    align: u64,
}

#[derive(Clone, Copy)]
struct Shdr {
    sh_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

pub fn parse(b: &[u8]) -> Result<Image, ImageError> {
    if b.len() < 64 {
        return Err(ImageError::Truncated);
    }
    if b[4] != 2 {
        return Err(ImageError::Unsupported("ELF32 (only ELF64 is loadable)"));
    }
    if b[5] != 1 {
        return Err(ImageError::Unsupported("big-endian ELF"));
    }

    let e_type = read_u16(b, 16)?;
    let e_machine = read_u16(b, 18)?;
    let entry = read_u64(b, 24)?;
    let phoff = read_u64(b, 32)? as usize;
    let shoff = read_u64(b, 40)? as usize;
    let phentsize = read_u16(b, 54)? as usize;
    let phnum = read_u16(b, 56)? as usize;
    let shentsize = read_u16(b, 58)? as usize;
    let shnum = read_u16(b, 60)? as usize;

    let arch = match e_machine {
        0x3E => Arch::X86_64,
        0xB7 => Arch::Aarch64,
        0x03 => Arch::X86,
        0x28 => Arch::Arm,
        0xF3 => Arch::Riscv64,
        _ => Arch::Unknown,
    };

    // Program headers.
    let mut phdrs = Vec::with_capacity(phnum);
    for i in 0..phnum {
        let off = phoff + i * phentsize;
        if phentsize < 56 {
            return Err(ImageError::Malformed("phentsize"));
        }
        phdrs.push(Phdr {
            p_type: read_u32(b, off)?,
            flags: read_u32(b, off + 4)?,
            off: read_u64(b, off + 8)?,
            vaddr: read_u64(b, off + 16)?,
            filesz: read_u64(b, off + 32)?,
            memsz: read_u64(b, off + 40)?,
            align: read_u64(b, off + 48)?,
        });
    }

    let mut segments = Vec::new();
    let mut page_align = 0x1000u64;
    for p in phdrs.iter().filter(|p| p.p_type == PT_LOAD) {
        page_align = page_align.max(p.align.clamp(0x1000, 0x20_0000));
        segments.push(Segment {
            name: None,
            vaddr: p.vaddr,
            mem_size: p.memsz,
            file_off: p.off,
            file_size: p.filesz,
            perm: Perm {
                read: p.flags & 4 != 0,
                write: p.flags & 2 != 0,
                exec: p.flags & 1 != 0,
            },
        });
    }
    if segments.is_empty() {
        return Err(ImageError::Malformed("no PT_LOAD segments"));
    }

    let base = segments
        .iter()
        .map(|s| align_down(s.vaddr, page_align))
        .min()
        .unwrap_or(0);

    let mut image = Image {
        format: Format::Elf,
        arch,
        kind: ImageKind::Unknown,
        base,
        entry,
        segments,
        deps: Vec::new(),
        imports: Vec::new(),
        exports: Vec::new(),
        relocs: Vec::new(),
        tls: None,
        page_align,
        has_signature: false,
        notes: Vec::new(),
    };

    let interp = phdrs.iter().find(|p| p.p_type == PT_INTERP);
    if let Some(p) = interp {
        let path = read_cstr(b, p.off as usize)?;
        image.deps.push(Dependency { name: path, kind: DepKind::Interpreter });
    }

    if let Some(p) = phdrs.iter().find(|p| p.p_type == PT_TLS) {
        image.tls = Some(TlsInfo {
            raw_size: p.filesz,
            zero_fill: p.memsz.saturating_sub(p.filesz),
            alignment: p.align.max(1),
            index_addr: 0,
            callback_addr: 0,
        });
    }

    if let Some(p) = phdrs.iter().find(|p| p.p_type == PT_GNU_STACK) {
        if p.flags & 1 != 0 {
            image.note("executable stack");
        }
    }

    // Dynamic section.
    let mut dyn_entries: Vec<(u64, u64)> = Vec::new();
    if let Some(p) = phdrs.iter().find(|p| p.p_type == PT_DYNAMIC) {
        let count = (p.filesz / 16) as usize;
        let start = p.off as usize;
        for i in 0..count {
            let off = start + i * 16;
            let tag = read_u64(b, off)?;
            let val = read_u64(b, off + 8)?;
            if tag == DT_NULL {
                break;
            }
            dyn_entries.push((tag, val));
        }
    }

    let find = |tag: u64| dyn_entries.iter().find(|(t, _)| *t == tag).map(|(_, v)| *v);
    let vaddr_to_off = |addr: u64| -> Option<u64> {
        for p in phdrs.iter().filter(|p| p.p_type == PT_LOAD) {
            if addr >= p.vaddr && addr < p.vaddr + p.filesz.max(1) {
                return Some(p.off + (addr - p.vaddr));
            }
        }
        None
    };

    let strtab_off = find(DT_STRTAB).and_then(vaddr_to_off);
    let strtab = |offset: u64| -> String {
        match strtab_off {
            Some(off) => read_cstr(b, off as usize + offset as usize).unwrap_or_default(),
            None => String::new(),
        }
    };

    for (tag, val) in &dyn_entries {
        match *tag {
            DT_NEEDED => image.deps.push(Dependency {
                name: strtab(*val),
                kind: DepKind::Library,
            }),
            DT_SONAME => image.note(alloc::format!("soname {}", strtab(*val))),
            DT_RPATH => image.note(alloc::format!("rpath {}", strtab(*val))),
            DT_RUNPATH => image.note(alloc::format!("runpath {}", strtab(*val))),
            DT_TEXTREL => image.note("TEXTREL"),
            DT_FLAGS if *val & DF_BIND_NOW != 0 => image.note("BIND_NOW"),
            _ => {}
        }
    }

    // Relocations: the RELA table plus the PLT table when it is RELA-based.
    // Each table carries its own byte length in the dynamic section.
    let mut rela_tables: Vec<(u64, u64)> = Vec::new();
    if let (Some(table), Some(size)) = (find(DT_RELA), find(DT_RELASZ)) {
        rela_tables.push((table, size));
    }
    if find(DT_PLTREL) == Some(7) {
        if let (Some(table), Some(size)) = (find(DT_JMPREL), find(DT_PLTRELSZ)) {
            rela_tables.push((table, size));
        }
    }
    for (table, size) in rela_tables {
        let Some(file_off) = vaddr_to_off(table) else { continue };
        let entries = (size / 24) as usize;
        for i in 0..entries {
            let off = file_off as usize + i * 24;
            if off + 24 > b.len() {
                return Err(ImageError::Truncated);
            }
            let r_offset = read_u64(b, off)?;
            let r_info = read_u64(b, off + 8)?;
            let r_addend = read_u64(b, off + 16)? as i64;
            let r_type = (r_info & 0xffff_ffff) as u32;
            let sym = (r_info >> 32) as u32;
            let kind = match arch {
                Arch::Aarch64 => match r_type {
                    0 => RelocKind::None,
                    1027 => RelocKind::Rebase,
                    1025 => RelocKind::Import,
                    1026 => RelocKind::Import,
                    _ => RelocKind::Symbol,
                },
                _ => match r_type {
                    0 => RelocKind::None,
                    8 => RelocKind::Rebase,
                    6 | 7 => RelocKind::Import,
                    _ => RelocKind::Symbol,
                },
            };
            if kind != RelocKind::None {
                image.relocs.push(Reloc {
                    offset: r_offset,
                    kind,
                    addend: r_addend,
                    symbol: (kind == RelocKind::Import || kind == RelocKind::Symbol).then_some(sym),
                });
            }
            if image.relocs.len() > 1_000_000 {
                return Err(ImageError::Malformed("relocation explosion"));
            }
        }
    }
    if find(DT_RELACOUNT).is_none() && find(DT_RELA).is_some() {
        image.note("RELA");
    }

    // Dynamic symbol table: exports (defined) and imports (undefined).
    if shoff != 0 && shnum > 0 && shentsize >= 64 {
        let mut shdrs = Vec::with_capacity(shnum);
        for i in 0..shnum {
            let off = shoff + i * shentsize;
            shdrs.push(Shdr {
                sh_type: read_u32(b, off + 4)?,
                offset: read_u64(b, off + 24)?,
                size: read_u64(b, off + 32)?,
                link: read_u32(b, off + 40)?,
                entsize: read_u64(b, off + 56)?,
            });
        }
        for sh in shdrs.iter().filter(|s| s.sh_type == SHT_DYNSYM) {
            let str_sh = shdrs.get(sh.link as usize).copied();
            let Some(str_sh) = str_sh else { continue };
            let entsize = if sh.entsize == 0 { 24 } else { sh.entsize } as usize;
            let count = (sh.size / entsize as u64) as usize;
            for i in 1..count {
                let sym = sh.offset as usize + i * entsize;
                let st_name = read_u32(b, sym)?;
                let st_info = *b.get(sym + 4).ok_or(ImageError::Truncated)?;
                let st_shndx = read_u16(b, sym + 6)?;
                let st_value = read_u64(b, sym + 8)?;
                if st_name == 0 {
                    continue;
                }
                let bind = st_info >> 4;
                if bind != 1 && bind != 2 {
                    continue; // LOCAL / other: not part of the dynamic surface
                }
                let name = read_cstr(b, str_sh.offset as usize + st_name as usize)?;
                if st_shndx == 0 {
                    image.imports.push(Import { library: String::new(), name: Some(name), ordinal: None });
                } else {
                    image.exports.push(Export { name: Some(name), address: st_value, forwarded_to: None });
                }
            }
        }
    }

    image.kind = match e_type {
        1 => ImageKind::Object,
        2 => ImageKind::Executable,
        3 if interp.is_some() => ImageKind::Executable, // PIE
        3 => ImageKind::SharedLibrary,
        4 => ImageKind::Core,
        _ => ImageKind::Unknown,
    };
    if e_type == 3 && interp.is_some() {
        image.note("PIE");
    }
    if e_type == 2 {
        image.note("ET_EXEC");
    }
    if interp.is_none() && e_type != 1 {
        image.note("static");
    }

    Ok(image)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::synth;

    #[test]
    fn parses_synthetic_pie() {
        let bytes = synth::minimal_elf();
        let img = parse(&bytes).expect("parse");
        assert_eq!(img.format, Format::Elf);
        assert_eq!(img.arch, Arch::X86_64);
        assert_eq!(img.kind, ImageKind::Executable);
        assert_eq!(img.entry, 0x180);
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].perm, Perm::RX);
        assert_eq!(img.deps.len(), 2);
        assert_eq!(img.deps[0].kind, DepKind::Interpreter);
        assert_eq!(img.deps[0].name, "/lib64/ld-linux-x86-64.so.2");
        assert_eq!(img.deps[1].name, "libc.so.6");
        assert_eq!(img.relocs.len(), 1);
        assert_eq!(img.relocs[0].kind, RelocKind::Rebase);
        assert!(img.notes.iter().any(|n| n == "PIE"));
    }

    #[test]
    fn rejects_elf32_and_big_endian() {
        let mut bytes = synth::minimal_elf();
        bytes[4] = 1;
        assert!(matches!(parse(&bytes), Err(ImageError::Unsupported(_))));
        let mut bytes = synth::minimal_elf();
        bytes[5] = 2;
        assert!(matches!(parse(&bytes), Err(ImageError::Unsupported(_))));
    }

    /// The sandbox's own /bin/sh and /bin/ls are real glibc binaries: parse them.
    #[test]
    fn parses_real_host_binaries() {
        for path in ["/bin/ls", "/bin/sh", "/usr/bin/env"] {
            let Ok(bytes) = std::fs::read(path) else { continue };
            let img = parse(&bytes).unwrap_or_else(|e| panic!("{path}: {e}"));
            assert_eq!(img.format, Format::Elf);
            assert!(!img.segments.is_empty());
            assert!(img.entry != 0 || img.kind == ImageKind::SharedLibrary);
            let has_libc = img.deps.iter().any(|d| d.name.contains("libc.so"));
            assert!(has_libc, "{path} should link libc: {:?}", img.deps);
        }
    }
}
