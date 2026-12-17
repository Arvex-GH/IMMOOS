//! Executable image parsing for the three formats MOOS loads natively.
//!
//! This crate is deliberately *format-aware but policy-free*: it tells the loader what
//! segments exist, who needs what, which bytes must be adjusted for a chosen base
//! address, and where control enters. Nothing here maps memory or touches a process.
//!
//! Tested against real binaries on disk as well as synthetic images built in
//! `synth` (a 12-section Elixir of the smallest valid PE32+ and Mach-O a linker
//! could emit) so the parsers can be exercised without a cross-toolchain.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod elf;
mod macho;
mod pe;
pub mod synth;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Container format.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Format {
    Elf,
    Pe,
    MachO,
    Unknown,
}

impl Format {
    pub const fn name(self) -> &'static str {
        match self {
            Format::Elf => "ELF",
            Format::Pe => "PE",
            Format::MachO => "Mach-O",
            Format::Unknown => "unknown",
        }
    }
}

/// Instruction set of an image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Arch {
    X86_64,
    Aarch64,
    X86,
    Arm,
    Riscv64,
    Unknown,
}

impl Arch {
    pub const fn name(self) -> &'static str {
        match self {
            Arch::X86_64 => "x86-64",
            Arch::Aarch64 => "aarch64",
            Arch::X86 => "x86",
            Arch::Arm => "arm",
            Arch::Riscv64 => "riscv64",
            Arch::Unknown => "unknown",
        }
    }

    pub const fn pointer_size(self) -> u64 {
        match self {
            Arch::X86 | Arch::Arm => 4,
            Arch::Unknown => 8,
            _ => 8,
        }
    }

    /// Can this image's machine code execute on the CPU MOOS is running on?
    pub fn is_native(self, host: Arch) -> bool {
        self == host || self == Arch::Unknown
    }
}

/// What the image is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImageKind {
    Executable,
    SharedLibrary,
    Driver,
    Object,
    Core,
    Unknown,
}

impl ImageKind {
    pub const fn name(self) -> &'static str {
        match self {
            ImageKind::Executable => "executable",
            ImageKind::SharedLibrary => "shared library",
            ImageKind::Driver => "driver",
            ImageKind::Object => "object",
            ImageKind::Core => "core",
            ImageKind::Unknown => "unknown",
        }
    }
}

/// Page permissions of a segment.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Perm {
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

impl Perm {
    pub const NONE: Perm = Perm { read: false, write: false, exec: false };
    pub const R: Perm = Perm { read: true, write: false, exec: false };
    pub const RW: Perm = Perm { read: true, write: true, exec: false };
    pub const RX: Perm = Perm { read: true, write: false, exec: true };
    pub const RWX: Perm = Perm { read: true, write: true, exec: true };

    /// Three letters in `read/write/execute` order, dashes for absent rights.
    pub fn as_str(self) -> &'static str {
        match (self.read, self.write, self.exec) {
            (false, false, false) => "---",
            (true, false, false) => "r--",
            (true, true, false) => "rw-",
            (true, false, true) => "r-x",
            (true, true, true) => "rwx",
            (false, true, false) => "-w-",
            (false, false, true) => "--x",
            (false, true, true) => "-wx",
        }
    }

    /// Writability and executability in the same page runs against W^X.
    pub fn violates_wx(self) -> bool {
        self.write && self.exec
    }
}

/// A loadable(ish) region described in virtual-address space.
#[derive(Clone, Debug)]
pub struct Segment {
    pub name: Option<String>,
    pub vaddr: u64,
    pub mem_size: u64,
    pub file_off: u64,
    pub file_size: u64,
    pub perm: Perm,
}

impl Segment {
    pub fn end(&self) -> u64 {
        self.vaddr.saturating_add(self.mem_size)
    }

    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.vaddr && addr < self.end()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum DepKind {
    /// ELF `PT_INTERP`, Mach-O `LC_LOAD_DYLINKER`.
    Interpreter,
    Library,
    Framework,
    DelayLoad,
}

impl DepKind {
    pub const fn name(self) -> &'static str {
        match self {
            DepKind::Interpreter => "interpreter",
            DepKind::Library => "library",
            DepKind::Framework => "framework",
            DepKind::DelayLoad => "delay-load",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Dependency {
    pub name: String,
    pub kind: DepKind,
}

#[derive(Clone, Debug)]
pub struct Import {
    pub library: String,
    pub name: Option<String>,
    pub ordinal: Option<u16>,
}

impl fmt::Display for Import {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // ELF imports are dynamic symbols with no owning library, so print them bare.
        if !self.library.is_empty() {
            f.write_str(&self.library)?;
            f.write_str("!")?;
        }
        match (&self.name, self.ordinal) {
            (Some(n), _) => f.write_str(n),
            (None, Some(o)) => write!(f, "#{o}"),
            (None, None) => f.write_str("?"),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Export {
    pub name: Option<String>,
    pub address: u64,
    pub forwarded_to: Option<String>,
}

/// How a pointer-sized word in the image must be adjusted once a base is chosen.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RelocKind {
    /// Nothing to do.
    None,
    /// Add the load delta to the 8-byte word at `offset`.
    Dir64,
    /// Add the load delta to the 4-byte word at `offset`.
    HighLow,
    /// Import slot resolved by the dynamic linker (ELF GLOB_DAT / JUMP_SLOT).
    Import,
    /// Symbol-relative relocation, resolved by name at link-map time.
    Symbol,
    /// Mach-O rebase (add slide).
    Rebase,
    /// Mach-O bind (point at an imported symbol).
    Bind,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Reloc {
    /// Virtual address of the word to patch, relative to the image base.
    pub offset: u64,
    pub kind: RelocKind,
    pub addend: i64,
    /// Index into the image's symbol table, when the format uses one.
    pub symbol: Option<u32>,
}

#[derive(Clone, Debug, Default)]
pub struct TlsInfo {
    pub raw_size: u64,
    pub zero_fill: u64,
    pub alignment: u64,
    pub index_addr: u64,
    pub callback_addr: u64,
}

/// A parsed executable image.
#[derive(Clone, Debug)]
pub struct Image {
    pub format: Format,
    pub arch: Arch,
    pub kind: ImageKind,
    pub base: u64,
    pub entry: u64,
    pub segments: Vec<Segment>,
    pub deps: Vec<Dependency>,
    pub imports: Vec<Import>,
    pub exports: Vec<Export>,
    pub relocs: Vec<Reloc>,
    pub tls: Option<TlsInfo>,
    /// Segment alignment circle: 0x1000 for ELF, 0x1000+ for PE, 0x4000 for Mach-O.
    pub page_align: u64,
    pub has_signature: bool,
    /// Facts worth surfacing to a human (`PIE`, `subsystem: windows-gui`, ...).
    pub notes: Vec<String>,
}

impl Image {
    /// Highest virtual address covered by the image.
    pub fn extent(&self) -> u64 {
        self.segments
            .iter()
            .map(|s| s.end())
            .max()
            .unwrap_or(0)
            .saturating_sub(self.base)
    }

    /// Whether the image is position independent, i.e. safe to load anywhere.
    pub fn is_relocatable(&self) -> bool {
        !self.relocs.is_empty()
    }

    pub fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }

    pub fn depends_on(&self, needle: &str) -> bool {
        self.deps.iter().any(|d| d.name.contains(needle))
    }

    /// Segment name, or a synthetic one for formats without names.
    pub fn segment_label(&self, index: usize) -> String {
        match &self.segments[index].name {
            Some(n) => n.clone(),
            None => alloc::format!("seg{}", index),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ImageError {
    Truncated,
    BadMagic,
    Unsupported(&'static str),
    Malformed(&'static str),
}

impl fmt::Display for ImageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ImageError::Truncated => f.write_str("truncated image"),
            ImageError::BadMagic => f.write_str("unrecognised magic"),
            ImageError::Unsupported(s) => write!(f, "unsupported: {s}"),
            ImageError::Malformed(s) => write!(f, "malformed: {s}"),
        }
    }
}

/// Cheap header sniff used to pick a parser.
pub use synth::{minimal_elf as synth_elf, minimal_macho as synth_macho, minimal_pe as synth_pe};

pub fn probe(bytes: &[u8]) -> Format {
    if bytes.len() >= 4 {
        if bytes[0..4] == [0x7f, b'E', b'L', b'F'] {
            return Format::Elf;
        }
        // Mach-O thin, both endiannesses, 32 and 64 bit.
        let be = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if matches!(be, 0xFEED_FACE | 0xFEED_FACF | 0xCEFA_EDFE | 0xCFFA_EDFE | 0xCAFE_BABE | 0xCAFE_BABF) {
            return Format::MachO;
        }
    }
    if bytes.len() >= 0x40 && bytes[0] == b'M' && bytes[1] == b'Z' {
        if let Ok(lfanew) = read_u32(bytes, 0x3C) {
            let off = lfanew as usize;
            if bytes.len() >= off + 4 && bytes[off..off + 4] == [b'P', b'E', 0, 0] {
                return Format::Pe;
            }
        }
        // A DOS executable is still a PE-family container.
        return Format::Pe;
    }
    Format::Unknown
}

/// Parses any supported image.
pub fn parse(bytes: &[u8]) -> Result<Image, ImageError> {
    match probe(bytes) {
        Format::Elf => elf::parse(bytes),
        Format::Pe => pe::parse(bytes),
        Format::MachO => macho::parse(bytes),
        Format::Unknown => Err(ImageError::BadMagic),
    }
}

// --- little reading helpers shared by every parser -------------------------------

pub(crate) fn read_u16(b: &[u8], off: usize) -> Result<u16, ImageError> {
    let s = slice(b, off, 2)?;
    Ok(u16::from_le_bytes([s[0], s[1]]))
}

pub(crate) fn read_u32(b: &[u8], off: usize) -> Result<u32, ImageError> {
    let s = slice(b, off, 4)?;
    Ok(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

pub(crate) fn read_u64(b: &[u8], off: usize) -> Result<u64, ImageError> {
    let s = slice(b, off, 8)?;
    let mut w = [0u8; 8];
    w.copy_from_slice(s);
    Ok(u64::from_le_bytes(w))
}

pub(crate) fn slice(b: &[u8], off: usize, len: usize) -> Result<&[u8], ImageError> {
    let end = off.checked_add(len).ok_or(ImageError::Truncated)?;
    b.get(off..end).ok_or(ImageError::Truncated)
}

/// Reads a NUL-terminated string at `off`, lossily decoded, capped at 4096 bytes.
pub(crate) fn read_cstr(b: &[u8], off: usize) -> Result<String, ImageError> {
    let tail = b.get(off..).ok_or(ImageError::Truncated)?;
    let end = tail.iter().position(|&c| c == 0).unwrap_or(tail.len().min(4096));
    Ok(String::from_utf8_lossy(&tail[..end]).into_owned())
}

pub(crate) fn align_down(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v / a * a }
}

#[allow(dead_code)]
pub(crate) fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_rejects_garbage() {
        assert_eq!(probe(b"not a binary at all"), Format::Unknown);
        assert_eq!(probe(&[]), Format::Unknown);
    }

    #[test]
    fn probe_recognises_all_three() {
        let pe = synth::minimal_pe();
        let macho = synth::minimal_macho();
        let elf = synth::minimal_elf();
        assert_eq!(probe(&pe), Format::Pe);
        assert_eq!(probe(&macho), Format::MachO);
        assert_eq!(probe(&elf), Format::Elf);
    }

    #[test]
    fn perm_violates_wx() {
        assert!(Perm::RWX.violates_wx());
        assert!(!Perm::RX.violates_wx());
        assert_eq!(Perm::RX.as_str(), "r-x");
    }
}
