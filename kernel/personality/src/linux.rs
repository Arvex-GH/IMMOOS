//! Linux (Debian direction): x86-64 syscall numbers, `-errno` returns, byte paths.
//!
//! Families this layer targets, all of which reach the core unchanged:
//! glibc and musl dynamic loading, `openat`-only userland, `getdents64`, epoll-class
//! readiness, `clone`-based threads, and the `auxv` start-up contract from
//! `moos_loader::startup`.

use moos_abi::call::CoreCall;
use moos_abi::error::{CoreError, CoreResult};
use moos_abi::mem::Memory;
use moos_abi::personality::Personality;

use crate::{decode_path, Decoded};

pub const SYS_READ: u64 = 0;
pub const SYS_WRITE: u64 = 1;
pub const SYS_OPEN: u64 = 2;
pub const SYS_CLOSE: u64 = 3;
pub const SYS_STAT: u64 = 4;
pub const SYS_FSTAT: u64 = 5;
pub const SYS_LSTAT: u64 = 6;
pub const SYS_LSEEK: u64 = 8;
pub const SYS_MMAP: u64 = 9;
pub const SYS_MPROTECT: u64 = 10;
pub const SYS_MUNMAP: u64 = 11;
pub const SYS_GETPID: u64 = 39;
pub const SYS_EXIT: u64 = 60;
pub const SYS_MKDIR: u64 = 83;
pub const SYS_UNLINK: u64 = 87;
pub const SYS_GETTID: u64 = 186;
pub const SYS_GETDENTS64: u64 = 217;
pub const SYS_EXIT_GROUP: u64 = 231;
pub const SYS_OPENAT: u64 = 257;
pub const SYS_UNLINKAT: u64 = 263;
pub const SYS_GETRANDOM: u64 = 318;

/// `AT_FDCWD`: the only dirfd value supported until per-process directory handles
/// land with the real file-descriptor table.
pub const AT_FDCWD: i64 = -100;

pub const O_WRONLY: u32 = 0o1;
pub const O_RDWR: u32 = 0o2;
pub const O_CREAT: u32 = 0o100;
pub const O_EXCL: u32 = 0o200;
pub const O_TRUNC: u32 = 0o1000;
pub const O_APPEND: u32 = 0o2000;
pub const O_DIRECTORY: u32 = 0o200000;

pub fn translate(nr: u64) -> Option<CoreCall> {
    Some(match nr {
        SYS_READ => CoreCall::Read,
        SYS_WRITE => CoreCall::Write,
        SYS_OPEN | SYS_OPENAT => CoreCall::Open,
        SYS_CLOSE => CoreCall::Close,
        SYS_STAT | SYS_LSTAT => CoreCall::Stat,
        SYS_FSTAT => CoreCall::Stat,
        SYS_LSEEK => CoreCall::Seek,
        SYS_MKDIR => CoreCall::CreateDir,
        SYS_UNLINK | SYS_UNLINKAT => CoreCall::Unlink,
        SYS_GETDENTS64 => CoreCall::ReadDir,
        SYS_MMAP => CoreCall::Map,
        SYS_MPROTECT => CoreCall::Protect,
        SYS_MUNMAP => CoreCall::Unmap,
        SYS_EXIT | SYS_EXIT_GROUP => CoreCall::ProcessExit,
        SYS_GETRANDOM => CoreCall::RandomBytes,
        _ => return None,
    })
}

pub fn open_flags(flags: u32) -> moos_core::OpenFlags {
    use moos_core::OpenFlags;
    let mut f = OpenFlags::default();
    match flags & 0o3 {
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
    let p = Personality::Linux;
    match frame.nr {
        SYS_READ => Ok(Decoded::new(CoreCall::Read, [a[0], a[1], a[2], 0, 0, 0])),
        SYS_WRITE => Ok(Decoded::new(CoreCall::Write, [a[0], a[1], a[2], 0, 0, 0])),

        SYS_OPEN => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::Open, [open_flags(a[1] as u32).bits() as u64, 0, 0, 0, 0, 0])
                .with_path(path))
        }

        SYS_OPENAT => {
            let dirfd = a[0] as i64;
            if dirfd != AT_FDCWD {
                return Err(CoreError::NotSupported);
            }
            let path = decode_path(p, a[1], mem, cwd)?;
            Ok(Decoded::new(CoreCall::Open, [open_flags(a[2] as u32).bits() as u64, 0, 0, 0, 0, 0])
                .with_path(path))
        }

        SYS_CLOSE => Ok(Decoded::new(CoreCall::Close, [a[0], 0, 0, 0, 0, 0])),

        SYS_STAT | SYS_LSTAT => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::Stat, [a[1], 0, 0, 0, 0, 0]).with_path(path))
        }

        SYS_FSTAT => Ok(Decoded::new(CoreCall::Stat, [a[1], a[0], 0, 0, 0, 0])),

        SYS_LSEEK => Ok(Decoded::new(CoreCall::Seek, [a[0], a[1], a[2], 0, 0, 0])),

        SYS_GETDENTS64 => Ok(Decoded::new(CoreCall::ReadDir, [a[1], a[2], a[0], 0, 0, 0])),

        SYS_MKDIR => {
            let path = decode_path(p, a[0], mem, cwd)?;
            Ok(Decoded::new(CoreCall::CreateDir, [a[1], 0, 0, 0, 0, 0]).with_path(path))
        }

        SYS_UNLINK | SYS_UNLINKAT => {
            let ptr = if frame.nr == SYS_UNLINK { a[0] } else { a[1] };
            let path = decode_path(p, ptr, mem, cwd)?;
            Ok(Decoded::new(CoreCall::Unlink, [0; 6]).with_path(path))
        }

        SYS_EXIT | SYS_EXIT_GROUP => Ok(Decoded::new(CoreCall::ProcessExit, [a[0], 0, 0, 0, 0, 0])),

        SYS_GETRANDOM => Ok(Decoded::new(CoreCall::RandomBytes, [a[0], a[1], a[2], 0, 0, 0])),

        // Answered from the personality: the core does not care what a process calls
        // itself, and these two must never allocate or block.
        SYS_GETPID | SYS_GETTID => {
            let mut d = Decoded::new(CoreCall::Nop, [0; 6]);
            d.immediate = Some(pid as u64);
            Ok(d)
        }

        SYS_MMAP => Err(CoreError::NotImplemented),
        SYS_MPROTECT => Err(CoreError::NotImplemented),
        SYS_MUNMAP => Err(CoreError::NotImplemented),

        _ => Err(CoreError::NotImplemented),
    }
}
