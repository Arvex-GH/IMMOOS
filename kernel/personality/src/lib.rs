//! Personalities: the three translation layers in front of the core.
//!
//! A personality is *only* translation. It owns:
//!
//! * the syscall numbering and calling convention of its world,
//! * how a path is spelled (and therefore how it maps into the one namespace),
//! * how arguments are laid out in user memory (structs, strings, UTF-16),
//! * how results and errors are spelled (`-errno`, `NTSTATUS`, `errno`).
//!
//! It owns no policy: no scheduler, no cache, no filesystem, no process table. That is
//! why running a Linux program, a Windows program and a Mac program at the same time
//! costs one kernel and zero emulation.

#![forbid(unsafe_code)]

extern crate alloc;

pub mod darwin;
pub mod linux;
pub mod nt;

use moos_abi::call::{CallFrame, CoreCall};
use moos_abi::error::{CoreError, CoreResult};
use moos_abi::mem::Memory;
use moos_abi::personality::Personality;
use moos_core::dispatch::{CallCtx, Syscalls};
use moos_vfs::path;

/// Everything that happened during one syscall, for tracing and for the shell's
/// `--trace` mode. The returned `u64` alone is what the application sees.
#[derive(Clone, Debug)]
pub struct Trace {
    pub personality: Personality,
    pub number: u64,
    pub call: Option<CoreCall>,
    /// The system path the call resolved to, when it took one.
    pub system_path: Option<String>,
    pub error: Option<CoreError>,
    pub value: u64,
}

impl Trace {
    fn new(personality: Personality, number: u64) -> Self {
        Trace { personality, number, call: None, system_path: None, error: None, value: 0 }
    }
}

/// Result of decoding a personality's arguments into a core call.
pub struct Decoded {
    pub call: CoreCall,
    pub args: [u64; 6],
    /// System path, already translated.
    pub path: Option<String>,
    /// Values the personality can answer itself without involving the core
    /// (`getpid`, `uname` identity bits, `time`).
    pub immediate: Option<u64>,
    /// Extra work to do with the result: write a handle out to user memory.
    pub out_handle: Option<u64>,
}

impl Decoded {
    pub fn new(call: CoreCall, args: [u64; 6]) -> Self {
        Decoded { call, args, path: None, immediate: None, out_handle: None }
    }

    pub fn with_path(mut self, p: String) -> Self {
        self.path = Some(p);
        self
    }
}

/// Runs one syscall from `personality` against the core.
pub fn dispatch(
    kernel: &mut dyn Syscalls,
    personality: Personality,
    process: u32,
    cwd: &str,
    frame: CallFrame,
    mem: &mut dyn Memory,
) -> (u64, Trace) {
    let mut trace = Trace::new(personality, frame.nr);

    let decoded = match personality {
        Personality::Linux => linux::decode(frame, cwd, mem, process),
        Personality::Windows => nt::decode(frame, cwd, mem, process),
        Personality::Darwin => darwin::decode(frame, cwd, mem, process),
    };

    let decoded = match decoded {
        Ok(d) => d,
        Err(e) => {
            trace.error = Some(e);
            let value = encode(personality, Err(e));
            trace.value = value;
            return (value, trace);
        }
    };

    trace.call = Some(decoded.call);
    trace.system_path = decoded.path.clone();

    if let Some(value) = decoded.immediate {
        trace.value = value;
        return (value, trace);
    }

    let mut ctx = CallCtx::new(process, decoded.call, decoded.args, mem);
    if let Some(p) = decoded.path {
        ctx = ctx.with_path(p);
    }
    let result = kernel.call(&mut ctx);

    // Some personalities return data through a pointer as well as a status.
    if let (Ok(value), Some(out)) = (&result, decoded.out_handle) {
        if mem.write_u64(out, *value).is_err() {
            let e = CoreError::Fault;
            trace.error = Some(e);
            let encoded = encode(personality, Err(e));
            trace.value = encoded;
            return (encoded, trace);
        }
    }

    if let Err(e) = &result {
        trace.error = Some(*e);
    }
    let value = encode(personality, result);
    trace.value = value;
    (value, trace)
}

/// Personality-specific spelling of a core result.
pub fn encode(personality: Personality, result: CoreResult<u64>) -> u64 {
    match personality {
        Personality::Linux => match result {
            Ok(v) => v,
            Err(e) => moos_abi::code::core_to_linux_return(e),
        },
        Personality::Windows => match result {
            Ok(_) => moos_abi::code::nt_status::SUCCESS as u64,
            Err(e) => moos_abi::code::core_to_nt(e) as u64,
        },
        Personality::Darwin => match result {
            Ok(v) => v,
            Err(e) => moos_abi::code::core_to_darwin_return(e),
        },
    }
}

/// Shared helper: decode a NUL-terminated path in the personality's dialect.
pub(crate) fn decode_path(
    p: Personality,
    addr: u64,
    mem: &dyn Memory,
    cwd: &str,
) -> CoreResult<String> {
    let max = p.dialect().max_path_extended();
    let raw = mem.read_cstr(addr, max)?;
    let text = core::str::from_utf8(&raw).map_err(|_| CoreError::NameInvalid)?;
    path::parse(p, text, cwd)
}

#[cfg(test)]
mod tests {
    use super::*;
    use moos_abi::mem::FlatMemory;

    #[test]
    fn encoding_differs_per_world() {
        let e = Err(CoreError::NotFound);
        assert_eq!(encode(Personality::Linux, e) as i64, -2);
        assert_eq!(encode(Personality::Windows, e), 0xC000_0034);
        assert_eq!(encode(Personality::Darwin, e), 2);
        assert_eq!(encode(Personality::Linux, Ok(3)), 3);
        assert_eq!(encode(Personality::Windows, Ok(3)), 0);
    }

    #[test]
    fn paths_are_translated_before_the_core_sees_them() {
        let mut mem = FlatMemory::new(0x1000, 256);
        let addr = mem.push_cstr(r"C:\Windows\System32\cmd.exe");
        let p = decode_path(Personality::Windows, addr, &mem, "/win/c").unwrap();
        assert_eq!(p, "/win/c/Windows/System32/cmd.exe");
    }
}
