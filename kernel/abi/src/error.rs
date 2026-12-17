//! The core error type.
//!
//! One error set for the whole kernel; each personality projects it onto its own
//! vocabulary in [`crate::code`]. Keeping the kernel's errors personality-neutral is
//! what stops "errno-ism" from leaking into the design.

use core::fmt;

#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CoreError {
    /// The final name component does not exist.
    NotFound,
    /// A directory component of the path does not exist.
    PathNotFound,
    AccessDenied,
    InvalidHandle,
    /// The handle was valid once; it has been closed since.
    StaleHandle,
    InvalidArgument,
    /// The name is syntactically impossible in this dialect.
    NameInvalid,
    NameTooLong,
    /// The name already exists where the operation required a new one.
    NameCollision,
    IsDirectory,
    NotDirectory,
    NotEmpty,
    /// In use, or the caller asked for an incompatible sharing mode.
    Busy,
    WouldBlock,
    Interrupted,
    /// Bad user pointer.
    Fault,
    Io,
    NoSpace,
    OutOfMemory,
    TooManyObjects,
    NotSupported,
    NotImplemented,
    NotExecutable,
    ReadOnly,
    BrokenPipe,
    TimedOut,
    Overflow,
    CrossDevice,
    EndOfFile,
    Deadlock,
    /// Symlink or reparse-point loop.
    Loop,
}

impl CoreError {
    /// Diagnostic spelling. Never shown to an application; personalities translate.
    pub const fn name(self) -> &'static str {
        match self {
            CoreError::NotFound => "NotFound",
            CoreError::PathNotFound => "PathNotFound",
            CoreError::AccessDenied => "AccessDenied",
            CoreError::InvalidHandle => "InvalidHandle",
            CoreError::StaleHandle => "StaleHandle",
            CoreError::InvalidArgument => "InvalidArgument",
            CoreError::NameInvalid => "NameInvalid",
            CoreError::NameTooLong => "NameTooLong",
            CoreError::NameCollision => "NameCollision",
            CoreError::IsDirectory => "IsDirectory",
            CoreError::NotDirectory => "NotDirectory",
            CoreError::NotEmpty => "NotEmpty",
            CoreError::Busy => "Busy",
            CoreError::WouldBlock => "WouldBlock",
            CoreError::Interrupted => "Interrupted",
            CoreError::Fault => "Fault",
            CoreError::Io => "Io",
            CoreError::NoSpace => "NoSpace",
            CoreError::OutOfMemory => "OutOfMemory",
            CoreError::TooManyObjects => "TooManyObjects",
            CoreError::NotSupported => "NotSupported",
            CoreError::NotImplemented => "NotImplemented",
            CoreError::NotExecutable => "NotExecutable",
            CoreError::ReadOnly => "ReadOnly",
            CoreError::BrokenPipe => "BrokenPipe",
            CoreError::TimedOut => "TimedOut",
            CoreError::Overflow => "Overflow",
            CoreError::CrossDevice => "CrossDevice",
            CoreError::EndOfFile => "EndOfFile",
            CoreError::Deadlock => "Deadlock",
            CoreError::Loop => "Loop",
        }
    }

    /// Safe for a personality to retry the identical call.
    pub const fn transient(self) -> bool {
        matches!(self, CoreError::WouldBlock | CoreError::Interrupted)
    }
}

impl fmt::Display for CoreError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

pub type CoreResult<T> = Result<T, CoreError>;
