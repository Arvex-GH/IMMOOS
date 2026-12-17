//! Hand-built minimal images used by the test-suite.
//!
//! Each one is the smallest structurally valid image a linker could emit for its
//! format: enough program/load commands to have one executable segment, one data
//! segment, an entry point, a dependency, and at least one relocation. Building them
//! in code keeps the tests hermetic — no cross-toolchain, no checked-in blobs.

use alloc::vec;
use alloc::vec::Vec;

fn w16(b: &mut [u8], off: usize, v: u16) {
    b[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn w32(b: &mut [u8], off: usize, v: u32) {
    b[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn w64(b: &mut [u8], off: usize, v: u64) {
    b[off..off + 8].copy_from_slice(&v.to_le_bytes());
}

fn ws(b: &mut [u8], off: usize, s: &str) {
    b[off..off + s.len()].copy_from_slice(s.as_bytes());
}

/// ELF64 `ET_DYN` (PIE) with one `PT_LOAD`, an interpreter, a `DT_NEEDED`, and one
/// `R_X86_64_RELATIVE` relocation.
pub fn minimal_elf() -> Vec<u8> {
    let mut b = vec![0u8; 0x200];

    // e_ident
    b[0..4].copy_from_slice(&[0x7f, b'E', b'L', b'F']);
    b[4] = 2; // ELFCLASS64
    b[5] = 1; // ELFDATA2LSB
    b[6] = 1; // EV_CURRENT
    w16(&mut b, 16, 3); // ET_DYN
    w16(&mut b, 18, 0x3E); // EM_X86_64
    w32(&mut b, 20, 1);
    w64(&mut b, 24, 0x180); // e_entry
    w64(&mut b, 32, 0x40); // e_phoff
    w64(&mut b, 40, 0); // e_shoff
    w16(&mut b, 52, 64);
    w16(&mut b, 54, 56);
    w16(&mut b, 56, 3);
    w16(&mut b, 58, 64);

    // PT_LOAD covering the whole file at vaddr 0, R+X.
    let ph = |b: &mut [u8], i: usize, p_type: u32, flags: u32, off: u64, vaddr: u64, filesz: u64, memsz: u64, align: u64| {
        let at = 0x40 + i * 56;
        w32(b, at, p_type);
        w32(b, at + 4, flags);
        w64(b, at + 8, off);
        w64(b, at + 16, vaddr);
        w64(b, at + 32, filesz);
        w64(b, at + 40, memsz);
        w64(b, at + 48, align);
    };
    ph(&mut b, 0, 1, 5, 0, 0, 0x200, 0x200, 0x1000);
    ph(&mut b, 1, 3, 4, 0x0f0, 0x0f0, 29, 29, 1);
    ph(&mut b, 2, 2, 6, 0x150, 0x150, 96, 96, 8);

    ws(&mut b, 0x0f0, "/lib64/ld-linux-x86-64.so.2\0");
    // .dynstr
    ws(&mut b, 0x110, "\0libc.so.6\0");

    // .dynamic
    let dyn_entry = |b: &mut [u8], i: usize, tag: u64, val: u64| {
        let at = 0x150 + i * 16;
        w64(b, at, tag);
        w64(b, at + 8, val);
    };
    dyn_entry(&mut b, 0, 1, 1); // DT_NEEDED -> .dynstr+1
    dyn_entry(&mut b, 1, 5, 0x110); // DT_STRTAB
    dyn_entry(&mut b, 2, 10, 11); // DT_STRSZ
    dyn_entry(&mut b, 3, 7, 0x1c0); // DT_RELA
    dyn_entry(&mut b, 4, 8, 24); // DT_RELASZ
    dyn_entry(&mut b, 5, 0, 0); // DT_NULL

    // One R_X86_64_RELATIVE relocation at 0x100.
    w64(&mut b, 0x1c0, 0x100);
    w64(&mut b, 0x1c8, 8);
    w64(&mut b, 0x1d0, 0x180);

    b
}

/// PE32+ with `.text`/`.rdata`/`.reloc`, an import of `KERNEL32.dll!ExitProcess`,
/// two base relocations, a TLS directory, and console subsystem.
pub fn minimal_pe() -> Vec<u8> {
    let mut b = vec![0u8; 0x800];
    ws(&mut b, 0, "MZ");
    w32(&mut b, 0x3c, 0x80);

    let pe = 0x80;
    b[pe..pe + 4].copy_from_slice(b"PE\0\0");
    let coff = pe + 4;
    w16(&mut b, coff, 0x8664); // AMD64
    w16(&mut b, coff + 2, 3); // NumberOfSections
    w32(&mut b, coff + 4, 0);
    w32(&mut b, coff + 8, 0);
    w32(&mut b, coff + 12, 0);
    w16(&mut b, coff + 16, 0xf0); // SizeOfOptionalHeader
    w16(&mut b, coff + 18, 0x0022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    let opt = coff + 20;
    w16(&mut b, opt, 0x20b); // PE32+
    w32(&mut b, opt + 0x10, 0x1000); // AddressOfEntryPoint
    w64(&mut b, opt + 0x18, 0x1_4000_0000); // ImageBase
    w32(&mut b, opt + 0x20, 0x1000); // SectionAlignment
    w32(&mut b, opt + 0x24, 0x200); // FileAlignment
    w16(&mut b, opt + 0x28, 6); // MajorOperatingSystemVersion
    w16(&mut b, opt + 0x30, 6); // MajorSubsystemVersion
    w32(&mut b, opt + 0x38, 0x4000); // SizeOfImage
    w32(&mut b, opt + 0x3c, 0x200); // SizeOfHeaders
    w16(&mut b, opt + 0x44, 3); // windows-console
    w16(&mut b, opt + 0x46, 0x8160); // HIGH_ENTROPY_VA|ASLR|DEP|CFG|TS_AWARE
    w64(&mut b, opt + 0x48, 0x10_0000); // SizeOfStackReserve
    w64(&mut b, opt + 0x50, 0x1000);
    w64(&mut b, opt + 0x58, 0x10_0000);
    w64(&mut b, opt + 0x60, 0x1000);
    w32(&mut b, opt + 0x6c, 16); // NumberOfRvaAndSizes

    let dd = |b: &mut [u8], i: usize, rva: u32, size: u32| {
        w32(b, opt + 0x70 + i * 8, rva);
        w32(b, opt + 0x74 + i * 8, size);
    };
    dd(&mut b, 1, 0x2000, 40); // import
    dd(&mut b, 5, 0x3000, 12); // base relocations
    dd(&mut b, 9, 0x2080, 40); // TLS

    let sec = |b: &mut [u8], i: usize, name: &str, vsize: u32, va: u32, raw_off: u32, raw_size: u32, chars: u32| {
        let at = opt + 0xf0 + i * 40;
        ws(b, at, name);
        w32(b, at + 8, vsize);
        w32(b, at + 12, va);
        w32(b, at + 16, raw_size);
        w32(b, at + 20, raw_off);
        w32(b, at + 36, chars);
    };
    sec(&mut b, 0, ".text\0\0\0", 0x200, 0x1000, 0x200, 0x200, 0x6000_0020);
    sec(&mut b, 1, ".rdata\0\0", 0x200, 0x2000, 0x400, 0x200, 0x4000_0040);
    sec(&mut b, 2, ".reloc\0\0", 0x200, 0x3000, 0x600, 0x200, 0x4200_0040);

    // Import descriptor + tables, all inside .rdata (RVA 0x2000 == file 0x400).
    let rdata = 0x400;
    let rva = |a: u32| rdata + (a - 0x2000) as usize;
    w32(&mut b, rva(0x2000), 0x2050); // OriginalFirstThunk
    w32(&mut b, rva(0x2000) + 12, 0x2060); // Name
    w32(&mut b, rva(0x2000) + 16, 0x2040); // FirstThunk
    w64(&mut b, rva(0x2040), 0x2070); // IAT[0]
    w64(&mut b, rva(0x2050), 0x2070); // ILT[0]
    ws(&mut b, rva(0x2060), "KERNEL32.dll\0");
    w16(&mut b, rva(0x2070), 0);
    ws(&mut b, rva(0x2072), "ExitProcess\0");

    // TLS directory.
    let tls = rva(0x2080);
    w64(&mut b, tls, 0x1_4000_20b0); // StartAddressOfRawData
    w64(&mut b, tls + 8, 0x1_4000_20c0); // EndAddressOfRawData
    w64(&mut b, tls + 16, 0x1_4000_20f0); // AddressOfIndex
    w64(&mut b, tls + 24, 0); // AddressOfCallbacks
    w32(&mut b, tls + 32, 0x20); // SizeOfZeroFill
    w32(&mut b, tls + 36, 0x0030_0000); // alignment 1<<3

    // Base relocations: one DIR64 and one HIGHLOW in page 0x1000.
    let reloc = 0x600; // .reloc: RVA 0x3000, file offset 0x600
    w32(&mut b, reloc, 0x1000);
    w32(&mut b, reloc + 4, 12);
    w16(&mut b, reloc + 8, 0xa010);
    w16(&mut b, reloc + 10, 0x3020);

    b
}

/// Mach-O 64 executable with `__TEXT`/`__DATA`, `LC_MAIN`, one `LC_LOAD_DYLIB`, and a
/// dyld rebase stream describing a single pointer.
pub fn minimal_macho() -> Vec<u8> {
    let mut b = vec![0u8; 0x600];

    w32(&mut b, 0, 0xfeed_facf);
    w32(&mut b, 4, 0x0100_0007); // CPU_TYPE_X86_64
    w32(&mut b, 8, 3);
    w32(&mut b, 12, 2); // MH_EXECUTE

    let text_size = 72u32;
    let data_size = 72u32;
    let main_size = 24u32;
    let dylib_name = "/usr/lib/libSystem.B.dylib";
    let dylib_size = {
        let need = 24 + dylib_name.len() + 1;
        (need + 7) & !7
    } as u32;
    let dyld_size = 48u32;
    w32(&mut b, 16, 5);
    w32(&mut b, 20, text_size + data_size + main_size + dylib_size + dyld_size);
    w32(&mut b, 24, 0x0020_0085);

    let mut at = 32u32;
    let segment = |b: &mut [u8], at: u32, name: &str, vmaddr: u64, vmsize: u64, fileoff: u64, filesize: u64, prot: u32, size: u32| {
        w32(b, at as usize, 0x19);
        w32(b, at as usize + 4, size);
        ws(b, at as usize + 8, name);
        w64(b, at as usize + 24, vmaddr);
        w64(b, at as usize + 32, vmsize);
        w64(b, at as usize + 40, fileoff);
        w64(b, at as usize + 48, filesize);
        w32(b, at as usize + 56, prot);
        w32(b, at as usize + 60, prot);
        w32(b, at as usize + 64, 0); // nsects
        w32(b, at as usize + 68, 0);
    };
    segment(&mut b, at, "__TEXT", 0x1_0000_0000, 0x4000, 0, 0x400, 5, text_size);
    at += text_size;
    segment(&mut b, at, "__DATA", 0x1_0000_4000, 0x4000, 0x400, 0x200, 3, data_size);
    at += data_size;

    // LC_MAIN
    w32(&mut b, at as usize, 0x8000_0028);
    w32(&mut b, at as usize + 4, main_size);
    w64(&mut b, at as usize + 8, 0x200); // entryoff
    w64(&mut b, at as usize + 16, 0);
    at += main_size;

    // LC_LOAD_DYLIB
    w32(&mut b, at as usize, 0x0c);
    w32(&mut b, at as usize + 4, dylib_size);
    w32(&mut b, at as usize + 8, 24); // name offset
    w32(&mut b, at as usize + 12, 2);
    w32(&mut b, at as usize + 16, 0x10000);
    w32(&mut b, at as usize + 20, 0x10000);
    ws(&mut b, at as usize + 24, dylib_name);
    at += dylib_size;

    // LC_DYLD_INFO_ONLY: rebase stream at file offset 0x580.
    w32(&mut b, at as usize, 0x8000_0022);
    w32(&mut b, at as usize + 4, dyld_size);
    w32(&mut b, at as usize + 8, 0x580); // rebase_off
    w32(&mut b, at as usize + 12, 6); // rebase_size

    // SET_TYPE_IMM(1), SET_SEGMENT_AND_OFFSET_ULEB(__TEXT, 0x300), DO_REBASE_IMM_TIMES(1), DONE
    b[0x580..0x586].copy_from_slice(&[0x11, 0x20, 0x80, 0x06, 0x51, 0x00]);

    b
}
