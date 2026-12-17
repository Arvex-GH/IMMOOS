//! MOOS core ABI.
//!
//! Everything in the system — the kernel, every personality, every driver — agrees
//! on exactly one contract: the [`call::CoreCall`] surface described here. A
//! personality (Linux, Windows, Darwin) is a *translation* in front of that
//! surface, never a second kernel. That is what keeps three application worlds
//! running at native speed: there is one scheduler, one VFS, one VM, one object
//! store, and no instruction translation anywhere in the path.
//!
//! This crate has no dependencies and no `std`, so the identical definitions are
//! compiled into the kernel image and into host tools used for testing.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod aux;
pub mod call;
pub mod code;
pub mod error;
pub mod mem;
pub mod personality;

pub use call::{CallFrame, CoreCall};
pub use error::{CoreError, CoreResult};
pub use personality::{Dialect, Personality};

/// Version of the core ABI. Bumped when a `CoreCall` is added, removed, or changes
/// meaning. Personalities declare the ABI they were built against; the kernel
/// refuses to load a personality that expects a newer major version.
pub const ABI_VERSION: u32 = 1;

/// Human readable system identity, as reported by every personality's own
/// "what am I running on" call (`uname(2)`, `RtlGetVersion`, `sysctl kern.version`).
pub const SYSTEM_NAME: &str = "MOOS";
pub const SYSTEM_VERSION: &str = "0.0.1";
pub const SYSTEM_BUILD: &str = "core";
