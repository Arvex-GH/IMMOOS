//! The seam between personalities and the core.
//!
//! A personality does exactly two things here: it decodes its own calling convention
//! into a [`CallCtx`], and it encodes the core's answer back into its own error
//! vocabulary. Everything the call *means* is implemented once, behind [`Syscalls`].

use alloc::string::String;

use moos_abi::call::CoreCall;
use moos_abi::error::CoreResult;
use moos_abi::mem::Memory;

pub struct CallCtx<'a> {
    /// Calling process.
    pub process: u32,
    pub call: CoreCall,
    /// Raw argument words, still in the personality's own convention.
    pub args: [u64; 6],
    /// Set by the personality when the call takes a path. It has already been
    /// translated into the system namespace, because only the personality knows how
    /// its userland spells paths.
    pub path: Option<String>,
    pub mem: &'a mut dyn Memory,
}

impl<'a> CallCtx<'a> {
    pub fn new(process: u32, call: CoreCall, args: [u64; 6], mem: &'a mut dyn Memory) -> Self {
        CallCtx { process, call, args, path: None, mem }
    }

    pub fn with_path(mut self, path: impl Into<String>) -> Self {
        self.path = Some(path.into());
        self
    }

    pub fn arg(&self, i: usize) -> u64 {
        self.args.get(i).copied().unwrap_or(0)
    }
}

/// Implemented by the kernel. One implementation serves every personality.
pub trait Syscalls {
    fn call(&mut self, ctx: &mut CallCtx<'_>) -> CoreResult<u64>;
}
