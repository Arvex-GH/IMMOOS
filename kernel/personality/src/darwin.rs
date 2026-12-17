//! Darwin: XNU's BSD syscall class, POSIX-shaped API, `errno` returns.
//!
//! XNU encodes a syscall as a 24-bit call number plus a class byte in the high bits
//! (`SYCALL_CLASS_BSD` is 1). Mach traps live in a different class and will be served by
//! a separate Mach port layer, since they are IPC, not syscalls.
//!
//! Note that the *flag values* differ from Linux even where the calls look identical:
//! Darwin's `O_CREAT` is `0x200`, not `0o100`. Both are translated into the same
//! personality-neutral `OpenFlags`, which is the point of the design.

use moos_abi::call::CoreCall;
use moos_abi::error::{CoreError, CoreResult};
use moos_abi::mem::Memory;
use moos_abi::personality::Personality;

use crate::{decode_path, Decoded};

pub const SYSCALL_CLASS_BSD: u64 = 1;
pub const SYSCALL_CLASS_MASK: u64 = 0xFF00_0000;
pub const SYSCALL_NUMBER_MASK: u64 = 0x00FF_FFFF;

pub const SYS_EXIT: u64 = 1;
pub const SYS_READ: u64 = 3;
pub const SYS_WRITE: u64 = 4;
pub const SYS_OPEN: u64 = 5;
pub const SYS_CLOSE: u64 = 6;
pub const SYS_UNLINK: u64 = 10;
pub const SYS_CHDIR: u64 = 13;
pub const SYS_GETPID: u64 = 20;
pub const SYS_MMAP: u64 = 197;
pub const SYS_LSEEK: u64 = 199;
pub const SYS_MKDIR: u64 = 136;
pub const SYS_MUNMAP: u64 = 73;
pub const SYS_STAT64: u64 = 338;
pub const SYS_LSTAT64: u64 = 340;
pub const SYS_GETENTROPY: u64 = 500;

pub const O_WRONLY: u32 = 0x0001;
pub const O_RDWR: u32 = 0x0002;
pub const O_CREAT: u32 = 0x0200;
pub const O_TRUNC: u32 = 0x0400;
pub const O_APPEND: u32 = 0x0008;
pub const O_EXCL: u32 = 0x0800;
pub const O_DIRECTORY: u32 = 0x100000;

/// Splits the class byte off a Darwin syscall number.
pub fn split_class(nr: u64) -> (u64, u64) {
    (nr & SYSCALL_CLASS_MASK, nr & SYSCALL_NUMBER_MASK)
}

pub fn translate(nr: u64) -> Option<CoreCall> {
    let (class, number) = split_class(nr);
    if class != 0 && class != SYSCALL_CLASS_BSD << 24 {
        return None;
    }
    Some(match number {
        SYS_READ => CoreCall::Read,
        SYS_WRITE => CoreCall::Write,
        SYS_OPEN => CoreCall::Open,
        SYS_CLOSE => CoreCall::Close,
        SYS_LSEEK => CoreCall::Seek,
        SYS_MKDIR => CoreCall::CreateDir,
        SYS_UNLINK => CoreCall::Unlink,
        SYS_STAT64 | SYS_LSTAT64 => CoreCall::Stat,
        SYS_EXIT => CoreCall::ProcessExit,
        SYS_MMAP => CoreCall::Map,
        SYS_MUNMAP => CoreCall::Unmap,
        SYS_GETENTROPY => CoreCall::RandomBytes,
        _ => return None,
    })
}

pub fn open_flags(flags: u32) -> moos_core::OpenFlags {
    use moos_core::OpenFlags;
    let mut f = OpenFlags::default();
    match flags & 0x3 {
        O_WRONLY => f.write = true,
        O_RDWR => {
            f.read = true;
            f.write = true;
        }
        _ => f.read = true,
    }
    f.create = flags & O_CREAT != 0;
    f.exclusive = flags & O_EXCL != 0;
    f.truncate = flags & O_TRUNC != 0;
    f.append = flags & O_APPEND != 0;
    f.directory = flags & O_DIRECTORY != 0;
    f
}

pub fn decode(
    frame: moos_abi::call::CallFrame,
    cwd: &str,
    mem: &dyn Memory,
    pid: u32,
) -> CoreResult<Decoded> {
    let a = frame.args;
    let p = Personality::Darwin;
    let (class, number) = split_class(frame.nr);
    if class != 0 && class != SYSCALL_CLASS_BSD << 24 {
        return Err(CoreError::NotImplemented);
    }
    match number {
        SYS_READ => Ok(Decoded::new(CoreCall::Read, [a[0], a[1], a[2], 0, 0, 0])),
        SYS_WRITE => Ok(Decoded::new(CoreCall::Write, [a[0], a[1], a[2], 0, 0, 0])),

        SYS_OPEN => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::Open, [open_flags(a[1] as u32).bits() as u64, 0, 0, 0, 0, 0])
                .with_path(path))
        }

        SYS_CLOSE => Ok(Decoded::new(CoreCall::Close, [a[0], 0, 0, 0, 0, 0])),
        SYS_LSEEK => Ok(Decoded::new(CoreCall::Seek, [a[0], a[1], a[2], 0, 0, 0])),

        SYS_STAT64 | SYS_LSTAT64 => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::Stat, [a[1], 0, 0, 0, 0, 0]).with_path(path))
        }

        SYS_MKDIR => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::CreateDir, [a[1], 0, 0, 0, 0, 0]).with_path(path))
        }

        SYS_UNLINK => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::Unlink, [0; 6]).with_path(path))
        }

        SYS_GETPID => {
            let mut d = Decoded::new(CoreCall::Nop, [0; 6]);
            d.immediate = Some(pid as u64);
            Ok(d)
        }

        SYS_EXIT => Ok(Decoded::new(CoreCall::ProcessExit, [a[0], 0, 0, 0, 0, 0])),
        SYS_GETENTROPY => Ok(Decoded::new(CoreCall::RandomBytes, [a[0], a[1], 0, 0, 0, 0])),

        SYS_MMAP | SYS_MUNMAP | SYS_CHDIR => Err(CoreError::NotImplemented),
        _ => Err(CoreError::NotImplemented),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn class_byte_is_stripped() {
        let with_class = (SYSCALL_CLASS_BSD << 24) | SYS_OPEN;
        assert_eq!(split_class(with_class), (SYSCALL_CLASS_BSD << 24, SYS_OPEN));
        assert_eq!(translate(with_class), Some(CoreCall::Open));
        assert_eq!(translate(SYS_OPEN), Some(CoreCall::Open));
        // Mach traps (class 0 with a negative number) are not BSD syscalls.
        assert_eq!(translate(0xFFFF_FFFF_FFFF_FFE5), None);
    }

    #[test]
    fn darwin_flag_values_differ_from_linux() {
        // O_CREAT is 0x200 here and 0o100 (0x40) on Linux; both mean "create".
        let d = open_flags(O_CREAT);
        assert!(d.create && d.read);
        assert_eq!(crate::linux::open_flags(0o100).create, true);
        assert_ne!(O_CREAT, 0o100);
    }
}
