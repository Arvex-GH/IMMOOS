//! Windows: the NT syscall surface.
//!
//! There are three things a Windows program can call, and MOOS handles each natively
//! rather than by translation at the instruction level:
//!
//! 1. **NT syscalls** — the `syscall` instruction with a service index in `eax`. Those
//!    indices are not a stable ABI, which is why [`derive_indices`] reads them out of
//!    `ntdll.dll` at boot instead of trusting a hard-coded table.
//! 2. **Win32** — kernel32/user32/gdi32, which on real Windows are ordinary DLLs on top
//!    of NT. MOOS provides them the same way: userland libraries over this surface.
//! 3. **Anything else** (kernel drivers) — a separate, privileged surface (M5+).
//!
//! Everything below is argument decoding and status encoding. The work itself is the
//! core's.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use moos_abi::call::CoreCall;
use moos_abi::error::{CoreError, CoreResult};
use moos_abi::mem::Memory;
use moos_abi::personality::Personality;

use crate::Decoded;

/// Canonical Windows 10 21H2 x64 service indices.
///
/// Treated as a fallback: at boot the loader walks `ntdll.dll`'s export table, reads
/// each stub, and pins the real index for this build (see [`derive_indices`]). An index
/// that disagrees with the running ntdll would be a silent ABI break, so the derived
/// value always wins.
pub mod index {
    pub const NT_READ_FILE: u32 = 0x06;
    pub const NT_WRITE_FILE: u32 = 0x08;
    pub const NT_CLOSE: u32 = 0x0F;
    pub const NT_QUERY_INFORMATION_FILE: u32 = 0x11;
    pub const NT_ALLOCATE_VIRTUAL_MEMORY: u32 = 0x18;
    pub const NT_FREE_VIRTUAL_MEMORY: u32 = 0x1E;
    pub const NT_QUERY_SYSTEM_INFORMATION: u32 = 0x24;
    pub const NT_TERMINATE_PROCESS: u32 = 0x29;
    pub const NT_YIELD_EXECUTION: u32 = 0x32;
    pub const NT_OPEN_FILE: u32 = 0x33;
    pub const NT_DELAY_EXECUTION: u32 = 0x34;
    pub const NT_CREATE_EVENT: u32 = 0x48;
    pub const NT_CREATE_SECTION: u32 = 0x4A;
    pub const NT_PROTECT_VIRTUAL_MEMORY: u32 = 0x50;
    pub const NT_CREATE_FILE: u32 = 0x55;
    pub const NT_QUERY_SYSTEM_TIME: u32 = 0x57;
    pub const NT_WAIT_FOR_SINGLE_OBJECT: u32 = 0x04;
}

/// Access mask bits that matter for opening a file.
pub const GENERIC_READ: u32 = 0x8000_0000;
pub const GENERIC_WRITE: u32 = 0x4000_0000;
pub const FILE_READ_DATA: u32 = 0x0001;
pub const FILE_WRITE_DATA: u32 = 0x0002;
pub const FILE_APPEND_DATA: u32 = 0x0004;

/// Creation dispositions.
pub const FILE_SUPERSEDE: u32 = 0;
pub const FILE_OPEN: u32 = 1;
pub const FILE_CREATE: u32 = 2;
pub const FILE_OPEN_IF: u32 = 3;
pub const FILE_OVERWRITE: u32 = 4;
pub const FILE_OVERWRITE_IF: u32 = 5;

/// Create options.
pub const FILE_DIRECTORY_FILE: u32 = 0x0000_0001;
pub const FILE_NON_DIRECTORY_FILE: u32 = 0x0000_0040;

pub fn translate(index: u64) -> Option<CoreCall> {
    Some(match index as u32 {
        index::NT_READ_FILE => CoreCall::Read,
        index::NT_WRITE_FILE => CoreCall::Write,
        index::NT_CLOSE => CoreCall::Close,
        index::NT_CREATE_FILE | index::NT_OPEN_FILE => CoreCall::Open,
        index::NT_TERMINATE_PROCESS => CoreCall::ProcessExit,
        index::NT_YIELD_EXECUTION => CoreCall::ThreadYield,
        index::NT_ALLOCATE_VIRTUAL_MEMORY => CoreCall::Map,
        index::NT_FREE_VIRTUAL_MEMORY => CoreCall::Unmap,
        index::NT_PROTECT_VIRTUAL_MEMORY => CoreCall::Protect,
        _ => return None,
    })
}

// --- user-memory structures ------------------------------------------------------

/// `OBJECT_ATTRIBUTES`: only the fields the loader must honour.
#[derive(Clone, Debug)]
pub struct ObjectAttributes {
    pub length: u32,
    pub root_directory: u64,
    pub name: String,
    pub attributes: u32,
}

pub const OBJECT_ATTRIBUTES_SIZE: u32 = 48;
const OA_OBJECT_NAME: u64 = 16;
const OA_ATTRIBUTES: u64 = 24;

/// Reads an `OBJECT_ATTRIBUTES` and the `UNICODE_STRING` it points at.
pub fn read_object_attributes(addr: u64, mem: &dyn Memory) -> CoreResult<ObjectAttributes> {
    let length = mem.read_u32(addr)?;
    if length != OBJECT_ATTRIBUTES_SIZE {
        // Windows rejects a structure whose Length is not the expected size.
        return Err(CoreError::InvalidArgument);
    }
    let root_directory = mem.read_u64(addr + 8)?;
    let name_ptr = mem.read_u64(addr + OA_OBJECT_NAME)?;
    let attributes = mem.read_u32(addr + OA_ATTRIBUTES)?;
    let name = if name_ptr == 0 {
        String::new()
    } else {
        read_unicode_string(name_ptr, mem)?
    };
    Ok(ObjectAttributes { length, root_directory, name, attributes })
}

/// Reads a `UNICODE_STRING` and converts UTF-16LE to UTF-8.
pub fn read_unicode_string(addr: u64, mem: &dyn Memory) -> CoreResult<String> {
    let byte_len = mem.read_u16(addr)? as usize;
    let buffer = mem.read_u64(addr + 8)?;
    if byte_len == 0 || buffer == 0 {
        return Ok(String::new());
    }
    if byte_len > 0x8000 || byte_len % 2 != 0 {
        return Err(CoreError::NameInvalid);
    }
    let mut raw = alloc::vec![0u8; byte_len];
    mem.read(buffer, &mut raw)?;
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    Ok(String::from_utf16_lossy(&units))
}

pub fn open_flags(access: u32, disposition: u32, options: u32) -> moos_core::OpenFlags {
    use moos_core::OpenFlags;
    let mut f = OpenFlags::default();
    f.read = access & (GENERIC_READ | FILE_READ_DATA) != 0 || access == 0;
    f.write = access & (GENERIC_WRITE | FILE_WRITE_DATA) != 0;
    f.append = access & FILE_APPEND_DATA != 0;
    f.create = matches!(disposition, FILE_CREATE | FILE_OPEN_IF | FILE_OVERWRITE_IF | FILE_SUPERSEDE);
    f.exclusive = disposition == FILE_CREATE;
    f.truncate = matches!(disposition, FILE_SUPERSEDE | FILE_OVERWRITE | FILE_OVERWRITE_IF);
    f.directory = options & FILE_DIRECTORY_FILE != 0;
    f
}

pub fn decode(
    frame: moos_abi::call::CallFrame,
    cwd: &str,
    mem: &dyn Memory,
    _pid: u32,
) -> CoreResult<Decoded> {
    let a = frame.args;
    let p = Personality::Windows;
    match frame.nr as u32 {
        index::NT_CREATE_FILE | index::NT_OPEN_FILE => {
            // Parameter order used by the trap shim: it compacts the first four
            // register parameters plus the stack-passed disposition/options so the
            // core sees one flat shape. The real order is documented above each const
            // and is restored by the shim, not by personality logic.
            let handle_out = a[0];
            let access = a[1] as u32;
            let oa = a[2];
            let disposition = if frame.nr as u32 == index::NT_OPEN_FILE { FILE_OPEN } else { a[4] as u32 };
            let options = a[5] as u32;

            let attrs = read_object_attributes(oa, mem)?;
            let path = moos_vfs::path::parse(p, &attrs.name, cwd)?;
            let flags = open_flags(access, disposition, options);
            let mut d = Decoded::new(CoreCall::Open, [flags.bits() as u64, 0, 0, 0, 0, 0]).with_path(path);
            d.out_handle = Some(handle_out);
            Ok(d)
        }

        // Shim order: handle, buffer, length, io-status-block.
        index::NT_READ_FILE => Ok(Decoded::new(CoreCall::Read, [a[0], a[1], a[2], 0, 0, 0])),
        index::NT_WRITE_FILE => Ok(Decoded::new(CoreCall::Write, [a[0], a[1], a[2], 0, 0, 0])),

        index::NT_CLOSE => Ok(Decoded::new(CoreCall::Close, [a[0], 0, 0, 0, 0, 0])),

        index::NT_TERMINATE_PROCESS => Ok(Decoded::new(CoreCall::ProcessExit, [a[1], 0, 0, 0, 0, 0])),
        index::NT_YIELD_EXECUTION => Ok(Decoded::new(CoreCall::ThreadYield, [0; 6])),

        index::NT_ALLOCATE_VIRTUAL_MEMORY => Ok(Decoded::new(CoreCall::Map, a)),
        index::NT_FREE_VIRTUAL_MEMORY => Ok(Decoded::new(CoreCall::Unmap, a)),
        index::NT_PROTECT_VIRTUAL_MEMORY => Ok(Decoded::new(CoreCall::Protect, a)),

        _ => Err(CoreError::NotImplemented),
    }
}

// --- deriving service indices from ntdll -----------------------------------------

/// Reads the service index out of an `ntdll` stub:
///
/// ```text
///   4C 8B D1        mov r10, rcx
///   B8 <imm32>      mov eax, <service index>
///   ...
///   0F 05           syscall
/// ```
///
/// Stub layout has been stable since Windows 10 1809. Anything that does not start with
/// the `mov r10, rcx` prologue is not a syscall stub and is skipped rather than guessed
/// at.
pub fn parse_stub(code: &[u8]) -> Option<u32> {
    if code.len() < 8 || code[0] != 0x4C || code[1] != 0x8B || code[2] != 0xD1 {
        return None;
    }
    if code[3] != 0xB8 {
        return None;
    }
    Some(u32::from_le_bytes([code[4], code[5], code[6], code[7]]))
}

/// Walks `ntdll.dll`'s exports and pins the service index of every syscall stub.
pub fn derive_indices(image_bytes: &[u8]) -> CoreResult<Vec<(String, u32)>> {
    let image = moos_image::parse(image_bytes).map_err(|_| CoreError::NotExecutable)?;
    let mut out = Vec::new();
    for export in &image.exports {
        let Some(name) = &export.name else { continue };
        if !name.starts_with("Nt") {
            continue;
        }
        // Export addresses are absolute; convert to a file offset through the section
        // that contains them.
        let Some(seg) = image
            .segments
            .iter()
            .find(|s| export.address >= s.vaddr && export.address < s.vaddr + s.file_size)
        else {
            continue;
        };
        let off = (seg.file_off + (export.address - seg.vaddr)) as usize;
        let Some(code) = image_bytes.get(off..off + 16) else { continue };
        if let Some(index) = parse_stub(code) {
            out.push((name.to_string(), index));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use moos_abi::mem::FlatMemory;

    #[test]
    fn stub_prologue_is_recognised() {
        assert_eq!(parse_stub(&[0x4C, 0x8B, 0xD1, 0xB8, 0x55, 0x00, 0x00, 0x00]), Some(0x55));
        assert_eq!(parse_stub(&[0x48, 0x83, 0xEC, 0x28]), None);
        assert_eq!(parse_stub(&[0x4C, 0x8B, 0xD1, 0x33, 0xC0, 0x00, 0x00, 0x00]), None);
    }

    #[test]
    fn unicode_string_roundtrip() {
        let mut mem = FlatMemory::new(0x1000, 512);
        let text_addr = 0x1100;
        let utf16: Vec<u8> = r"C:\Windows\System32\cmd.exe"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        mem.write(text_addr, &utf16).unwrap();
        // UNICODE_STRING at 0x1000.
        mem.write_u32(0x1000, utf16.len() as u32).unwrap();
        mem.write_u64(0x1008, text_addr).unwrap();
        let s = read_unicode_string(0x1000, &mem).unwrap();
        assert_eq!(s, r"C:\Windows\System32\cmd.exe");
    }

    #[test]
    fn object_attributes_must_declare_their_length() {
        let mem = FlatMemory::new(0x1000, 256);
        assert_eq!(read_object_attributes(0x1000, &mem).unwrap_err(), CoreError::InvalidArgument);
    }

    #[test]
    fn disposition_decides_creation() {
        assert!(open_flags(GENERIC_READ, FILE_OPEN, 0).read);
        assert!(!open_flags(GENERIC_READ, FILE_OPEN, 0).create);
        assert!(open_flags(GENERIC_WRITE, FILE_OPEN_IF, 0).create);
        assert!(open_flags(GENERIC_WRITE, FILE_OVERWRITE_IF, 0).truncate);
        assert!(open_flags(GENERIC_READ, FILE_OPEN, FILE_DIRECTORY_FILE).directory);
    }

    #[test]
    fn minimal_pe_has_no_syscall_stubs() {
        let bytes = moos_image::synth_pe();
        assert!(derive_indices(&bytes).unwrap().is_empty());
    }
}
