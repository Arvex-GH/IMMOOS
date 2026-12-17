//! Projection of [`CoreError`] onto each personality's own error vocabulary.
//!
//! These tables are the contract that makes a failing `open()` look native
//! everywhere: `-ENOENT` on Linux, `STATUS_OBJECT_NAME_NOT_FOUND` on Windows,
//! `errno = ENOENT` on Darwin.

use crate::error::CoreError;

/// Linux (and POSIX) errno values, as defined by <asm-generic/errno-base.h> and
/// <asm-generic/errno.h>. Linux returns `-errno` in `rax`.
pub mod linux_errno {
    pub const EPERM: i32 = 1;
    pub const ENOENT: i32 = 2;
    pub const ESRCH: i32 = 3;
    pub const EINTR: i32 = 4;
    pub const EIO: i32 = 5;
    pub const ENXIO: i32 = 6;
    pub const E2BIG: i32 = 7;
    pub const ENOEXEC: i32 = 8;
    pub const EBADF: i32 = 9;
    pub const ECHILD: i32 = 10;
    pub const EAGAIN: i32 = 11;
    pub const ENOMEM: i32 = 12;
    pub const EACCES: i32 = 13;
    pub const EFAULT: i32 = 14;
    pub const EBUSY: i32 = 16;
    pub const EEXIST: i32 = 17;
    pub const EXDEV: i32 = 18;
    pub const ENODEV: i32 = 19;
    pub const ENOTDIR: i32 = 20;
    pub const EISDIR: i32 = 21;
    pub const EINVAL: i32 = 22;
    pub const ENFILE: i32 = 23;
    pub const EMFILE: i32 = 24;
    pub const ENOTTY: i32 = 25;
    pub const ETXTBSY: i32 = 26;
    pub const EFBIG: i32 = 27;
    pub const ENOSPC: i32 = 28;
    pub const ESPIPE: i32 = 29;
    pub const EROFS: i32 = 30;
    pub const EPIPE: i32 = 32;
    pub const ERANGE: i32 = 34;
    pub const EDEADLK: i32 = 35;
    pub const ENAMETOOLONG: i32 = 36;
    pub const ENOSYS: i32 = 38;
    pub const ENOTEMPTY: i32 = 39;
    pub const ELOOP: i32 = 40;
    pub const EOVERFLOW: i32 = 75;
    pub const EOPNOTSUPP: i32 = 95;
    pub const ETIMEDOUT: i32 = 110;
    pub const ESTALE: i32 = 116;
}

/// NTSTATUS values used by the Windows personality.
///
/// The Windows personality derives syscall *indices* from ntdll at boot (see
/// `moos_personality::nt`), but status codes are fixed by the ABI and live here.
pub mod nt_status {
    pub const SUCCESS: u32 = 0x0000_0000;
    pub const TIMEOUT: u32 = 0x0000_0102;
    pub const PENDING: u32 = 0x0000_0103;

    pub const UNSUCCESSFUL: u32 = 0xC000_0001;
    pub const NOT_IMPLEMENTED: u32 = 0xC000_0002;
    pub const ACCESS_VIOLATION: u32 = 0xC000_0005;
    pub const INVALID_HANDLE: u32 = 0xC000_0008;
    pub const INVALID_PARAMETER: u32 = 0xC000_000D;
    pub const END_OF_FILE: u32 = 0xC000_0011;
    pub const NO_MEMORY: u32 = 0xC000_0017;
    pub const ACCESS_DENIED: u32 = 0xC000_0022;
    pub const BUFFER_TOO_SMALL: u32 = 0xC000_0023;
    pub const OBJECT_NAME_INVALID: u32 = 0xC000_0033;
    pub const OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
    pub const OBJECT_NAME_COLLISION: u32 = 0xC000_0035;
    pub const OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
    pub const SHARING_VIOLATION: u32 = 0xC000_0043;
    pub const INVALID_IMAGE_FORMAT: u32 = 0xC000_007B;
    pub const DISK_FULL: u32 = 0xC000_007F;
    pub const INTEGER_OVERFLOW: u32 = 0xC000_0095;
    pub const INSUFFICIENT_RESOURCES: u32 = 0xC000_009A;
    pub const MEDIA_WRITE_PROTECTED: u32 = 0xC000_00A2;
    pub const BUSY: u32 = 0xC000_00AE;
    pub const PIPE_DISCONNECTED: u32 = 0xC000_00B0;
    pub const FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;
    pub const NOT_SUPPORTED: u32 = 0xC000_00BB;
    pub const NOT_SAME_DEVICE: u32 = 0xC000_00D4;
    pub const DIRECTORY_NOT_EMPTY: u32 = 0xC000_0101;
    pub const NOT_A_DIRECTORY: u32 = 0xC000_0103;
    pub const NAME_TOO_LONG: u32 = 0xC000_0106;
    pub const CANCELLED: u32 = 0xC000_0120;
    pub const IO_DEVICE_ERROR: u32 = 0xC000_0185;
    pub const POSSIBLE_DEADLOCK: u32 = 0xC000_0196;
    pub const NOT_FOUND: u32 = 0xC000_0225;
    pub const RETRY: u32 = 0xC000_022D;
    pub const REPARSE_POINT_NOT_RESOLVED: u32 = 0xC000_0285;
}

/// Windows convention: the kernel returns a 32-bit NTSTATUS in `rax`.
pub fn core_to_nt(e: CoreError) -> u32 {
    use nt_status::*;
    match e {
        CoreError::NotFound => OBJECT_NAME_NOT_FOUND,
        CoreError::PathNotFound => OBJECT_PATH_NOT_FOUND,
        CoreError::AccessDenied => ACCESS_DENIED,
        CoreError::InvalidHandle | CoreError::StaleHandle => INVALID_HANDLE,
        CoreError::InvalidArgument => INVALID_PARAMETER,
        CoreError::NameInvalid => OBJECT_NAME_INVALID,
        CoreError::NameTooLong => NAME_TOO_LONG,
        CoreError::NameCollision => OBJECT_NAME_COLLISION,
        CoreError::IsDirectory => FILE_IS_A_DIRECTORY,
        CoreError::NotDirectory => NOT_A_DIRECTORY,
        CoreError::NotEmpty => DIRECTORY_NOT_EMPTY,
        CoreError::Busy => BUSY,
        CoreError::WouldBlock => RETRY,
        CoreError::Interrupted => CANCELLED,
        CoreError::Fault => ACCESS_VIOLATION,
        CoreError::Io => IO_DEVICE_ERROR,
        CoreError::NoSpace => DISK_FULL,
        CoreError::OutOfMemory => NO_MEMORY,
        CoreError::TooManyObjects => INSUFFICIENT_RESOURCES,
        CoreError::NotSupported => NOT_SUPPORTED,
        CoreError::NotImplemented => NOT_IMPLEMENTED,
        CoreError::NotExecutable => INVALID_IMAGE_FORMAT,
        CoreError::ReadOnly => MEDIA_WRITE_PROTECTED,
        CoreError::BrokenPipe => PIPE_DISCONNECTED,
        CoreError::TimedOut => TIMEOUT,
        CoreError::Overflow => INTEGER_OVERFLOW,
        CoreError::CrossDevice => NOT_SAME_DEVICE,
        CoreError::EndOfFile => END_OF_FILE,
        CoreError::Deadlock => POSSIBLE_DEADLOCK,
        CoreError::Loop => REPARSE_POINT_NOT_RESOLVED,
    }
}

/// POSIX (Linux and Darwin both) errno value, without the sign.
pub fn core_to_errno(e: CoreError) -> i32 {
    use linux_errno::*;
    match e {
        CoreError::NotFound | CoreError::PathNotFound => ENOENT,
        CoreError::AccessDenied => EACCES,
        CoreError::InvalidHandle => EBADF,
        CoreError::StaleHandle => ESTALE,
        CoreError::InvalidArgument | CoreError::NameInvalid => EINVAL,
        CoreError::NameTooLong => ENAMETOOLONG,
        CoreError::NameCollision => EEXIST,
        CoreError::IsDirectory => EISDIR,
        CoreError::NotDirectory => ENOTDIR,
        CoreError::NotEmpty => ENOTEMPTY,
        CoreError::Busy => EBUSY,
        CoreError::WouldBlock => EAGAIN,
        CoreError::Interrupted => EINTR,
        CoreError::Fault => EFAULT,
        CoreError::Io => EIO,
        CoreError::NoSpace => ENOSPC,
        CoreError::OutOfMemory => ENOMEM,
        CoreError::TooManyObjects => EMFILE,
        CoreError::NotSupported => EOPNOTSUPP,
        CoreError::NotImplemented => ENOSYS,
        CoreError::NotExecutable => ENOEXEC,
        CoreError::ReadOnly => EROFS,
        CoreError::BrokenPipe => EPIPE,
        CoreError::TimedOut => ETIMEDOUT,
        CoreError::Overflow => EOVERFLOW,
        CoreError::CrossDevice => EXDEV,
        // Linux and Darwin both signal EOF out of band, via a zero-length read.
        CoreError::EndOfFile => 0,
        CoreError::Deadlock => EDEADLK,
        CoreError::Loop => ELOOP,
    }
}

/// Linux returns negative errno from the syscall itself.
pub fn core_to_linux_return(e: CoreError) -> u64 {
    (-(core_to_errno(e) as i64)) as u64
}

/// Darwin's BSD layer returns the positive errno; libSystem converts it into
/// `-1` plus `uthread->uu_errno`. IOThrill-class failures are handled separately.
pub fn core_to_darwin_return(e: CoreError) -> u64 {
    core_to_errno(e) as u64
}

pub fn linux_errno_name(e: i32) -> &'static str {
    use linux_errno::*;
    match e {
        EPERM => "EPERM",
        ENOENT => "ENOENT",
        ESRCH => "ESRCH",
        EINTR => "EINTR",
        EIO => "EIO",
        ENXIO => "ENXIO",
        ENOEXEC => "ENOEXEC",
        EBADF => "EBADF",
        EAGAIN => "EAGAIN",
        ENOMEM => "ENOMEM",
        EACCES => "EACCES",
        EFAULT => "EFAULT",
        EBUSY => "EBUSY",
        EEXIST => "EEXIST",
        EXDEV => "EXDEV",
        ENODEV => "ENODEV",
        ENOTDIR => "ENOTDIR",
        EISDIR => "EISDIR",
        EINVAL => "EINVAL",
        ENFILE => "ENFILE",
        EMFILE => "EMFILE",
        ENOTTY => "ENOTTY",
        EFBIG => "EFBIG",
        ENOSPC => "ENOSPC",
        ESPIPE => "ESPIPE",
        EROFS => "EROFS",
        EPIPE => "EPIPE",
        ERANGE => "ERANGE",
        EDEADLK => "EDEADLK",
        ENAMETOOLONG => "ENAMETOOLONG",
        ENOSYS => "ENOSYS",
        ENOTEMPTY => "ENOTEMPTY",
        ELOOP => "ELOOP",
        EOVERFLOW => "EOVERFLOW",
        EOPNOTSUPP => "EOPNOTSUPP",
        ETIMEDOUT => "ETIMEDOUT",
        ESTALE => "ESTALE",
        _ => "E?",
    }
}

pub fn nt_status_name(s: u32) -> &'static str {
    use nt_status::*;
    match s {
        SUCCESS => "STATUS_SUCCESS",
        TIMEOUT => "STATUS_TIMEOUT",
        PENDING => "STATUS_PENDING",
        UNSUCCESSFUL => "STATUS_UNSUCCESSFUL",
        NOT_IMPLEMENTED => "STATUS_NOT_IMPLEMENTED",
        ACCESS_VIOLATION => "STATUS_ACCESS_VIOLATION",
        INVALID_HANDLE => "STATUS_INVALID_HANDLE",
        INVALID_PARAMETER => "STATUS_INVALID_PARAMETER",
        END_OF_FILE => "STATUS_END_OF_FILE",
        NO_MEMORY => "STATUS_NO_MEMORY",
        ACCESS_DENIED => "STATUS_ACCESS_DENIED",
        BUFFER_TOO_SMALL => "STATUS_BUFFER_TOO_SMALL",
        OBJECT_NAME_INVALID => "STATUS_OBJECT_NAME_INVALID",
        OBJECT_NAME_NOT_FOUND => "STATUS_OBJECT_NAME_NOT_FOUND",
        OBJECT_NAME_COLLISION => "STATUS_OBJECT_NAME_COLLISION",
        OBJECT_PATH_NOT_FOUND => "STATUS_OBJECT_PATH_NOT_FOUND",
        SHARING_VIOLATION => "STATUS_SHARING_VIOLATION",
        INVALID_IMAGE_FORMAT => "STATUS_INVALID_IMAGE_FORMAT",
        DISK_FULL => "STATUS_DISK_FULL",
        INTEGER_OVERFLOW => "STATUS_INTEGER_OVERFLOW",
        INSUFFICIENT_RESOURCES => "STATUS_INSUFFICIENT_RESOURCES",
        MEDIA_WRITE_PROTECTED => "STATUS_MEDIA_WRITE_PROTECTED",
        BUSY => "STATUS_BUSY",
        PIPE_DISCONNECTED => "STATUS_PIPE_DISCONNECTED",
        FILE_IS_A_DIRECTORY => "STATUS_FILE_IS_A_DIRECTORY",
        NOT_SUPPORTED => "STATUS_NOT_SUPPORTED",
        NOT_SAME_DEVICE => "STATUS_NOT_SAME_DEVICE",
        DIRECTORY_NOT_EMPTY => "STATUS_DIRECTORY_NOT_EMPTY",
        NOT_A_DIRECTORY => "STATUS_NOT_A_DIRECTORY",
        NAME_TOO_LONG => "STATUS_NAME_TOO_LONG",
        CANCELLED => "STATUS_CANCELLED",
        IO_DEVICE_ERROR => "STATUS_IO_DEVICE_ERROR",
        POSSIBLE_DEADLOCK => "STATUS_POSSIBLE_DEADLOCK",
        NOT_FOUND => "STATUS_NOT_FOUND",
        RETRY => "STATUS_RETRY",
        REPARSE_POINT_NOT_RESOLVED => "STATUS_REPARSE_POINT_NOT_RESOLVED",
        _ => "STATUS_?",
    }
}

/// `0xC0000034` -> `STATUS_OBJECT_NAME_NOT_FOUND`. Failure statuses set bit 31.
pub fn nt_status_is_error(s: u32) -> bool {
    s & 0xC000_0000 == 0xC000_0000
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::CoreError;

    #[test]
    fn every_error_has_a_native_spelling() {
        let all = [
            CoreError::NotFound,
            CoreError::PathNotFound,
            CoreError::AccessDenied,
            CoreError::InvalidHandle,
            CoreError::StaleHandle,
            CoreError::InvalidArgument,
            CoreError::NameInvalid,
            CoreError::NameTooLong,
            CoreError::NameCollision,
            CoreError::IsDirectory,
            CoreError::NotDirectory,
            CoreError::NotEmpty,
            CoreError::Busy,
            CoreError::WouldBlock,
            CoreError::Interrupted,
            CoreError::Fault,
            CoreError::Io,
            CoreError::NoSpace,
            CoreError::OutOfMemory,
            CoreError::TooManyObjects,
            CoreError::NotSupported,
            CoreError::NotImplemented,
            CoreError::NotExecutable,
            CoreError::ReadOnly,
            CoreError::BrokenPipe,
            CoreError::TimedOut,
            CoreError::Overflow,
            CoreError::CrossDevice,
            CoreError::EndOfFile,
            CoreError::Deadlock,
            CoreError::Loop,
        ];
        for e in all {
            // EOF is not an error on POSIX: read() reports it as a zero-length result.
            if e != CoreError::EndOfFile {
                assert_ne!(linux_errno_name(core_to_errno(e)), "E?", "{e:?}");
            }
            let s = core_to_nt(e);
            if e != CoreError::EndOfFile && e != CoreError::TimedOut {
                assert!(nt_status_is_error(s), "{e:?} -> {s:#x}");
            }
            assert_ne!(nt_status_name(s), "STATUS_?", "{e:?}");
        }
    }

    #[test]
    fn missing_file_looks_native_in_all_three_worlds() {
        let e = CoreError::NotFound;
        assert_eq!(core_to_linux_return(e) as i64, -2);
        assert_eq!(core_to_nt(e), 0xC000_0034);
        assert_eq!(core_to_darwin_return(e), 2);
    }
}
