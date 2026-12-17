//! Process start-up data layouts.
//!
//! The first thing every personality must do for a new process is hand it the stack
//! shape its C runtime expects. These are the three shapes, described as data so the
//! loader can lay them out without any personality-specific pointer arithmetic.

use alloc::vec::Vec;

/// Linux `auxv` keys (from `elf.h`).
pub mod at {
    pub const NULL: u64 = 0;
    pub const IGNORE: u64 = 1;
    pub const EXECFD: u64 = 2;
    pub const PHDR: u64 = 3;
    pub const PHENT: u64 = 4;
    pub const PHNUM: u64 = 5;
    pub const PAGESZ: u64 = 6;
    pub const BASE: u64 = 7;
    pub const FLAGS: u64 = 8;
    pub const ENTRY: u64 = 9;
    pub const UID: u64 = 11;
    pub const EUID: u64 = 12;
    pub const GID: u64 = 13;
    pub const EGID: u64 = 14;
    pub const PLATFORM: u64 = 15;
    pub const HWCAP: u64 = 16;
    pub const CLKTCK: u64 = 17;
    pub const SECURE: u64 = 23;
    pub const RANDOM: u64 = 25;
    pub const EXECFN: u64 = 31;
    pub const SYSINFO_EHDR: u64 = 33;
}

/// The initial stack a Linux program expects, top to bottom:
/// `argc, argv[], NULL, envp[], NULL, auxv pairs, NULL, strings`.
#[derive(Clone, Debug, Default)]
pub struct LinuxStartupStack {
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub auxv: Vec<(u64, u64)>,
    pub random: [u8; 16],
}

impl LinuxStartupStack {
    pub fn new(argv: Vec<Vec<u8>>, envp: Vec<Vec<u8>>) -> Self {
        Self { argv, envp, auxv: Vec::new(), random: [0; 16] }
    }

    /// Sizes in bytes of the pointer/auxv block (strings excluded).
    pub fn pointer_block_len(&self) -> usize {
        8 + 8 * self.argv.len() + 8 + 8 * self.envp.len() + 8 + 16 * self.auxv.len() + 16
    }
}

/// Darwin's `apple[]` vector, separate from argv/envp. Keys are `APPLE_*` in
/// `sys/appleapiopts.h`; the loader also has to place a stack canary, since
/// libSystem reads it from here before any user code runs.
#[derive(Clone, Debug, Default)]
pub struct AppleStartupVector {
    pub exec_path: Vec<u8>,
    pub argv: Vec<Vec<u8>>,
    pub envp: Vec<Vec<u8>>,
    pub apple_flags: u64,
    pub stack_guard: u64,
    pub ptr_munge: u64,
}

pub mod apple {
    pub const EXEC_PATH: u32 = 1;
    pub const ARGC: u32 = 2;
    pub const ARGV: u32 = 3;
    pub const ENVP: u32 = 4;
    pub const FLAGS: u32 = 5;
    pub const MAIN_STACK: u32 = 6;
    pub const PTR_MUNGE: u32 = 7;
    pub const STACK_GUARD: u32 = 9;
    pub const EXECUTABLE_PATH: u32 = 11;

    /// `AT_*`-style flags the C runtime inspects.
    pub const FLAG_RANDOMIZE: u64 = 0x1_0000_0000;
    pub const FLAG_DYLD: u64 = 0x2_0000_0000;
}

/// Offsets into the Windows `PEB` that userland actually dereferences early
/// (`RtlImageNtHeader`, TLS setup, `GetCommandLine`). The NT personality fills a real
/// PEB; this table is the single place those offsets are written down.
pub mod peb {
    pub const IMAGE_BASE_ADDRESS: u64 = 0x10;
    pub const LDR: u64 = 0x18;
    pub const PROCESS_PARAMETERS: u64 = 0x20;
    pub const PROCESS_HEAP: u64 = 0x30;
    pub const OS_MAJOR_VERSION: u64 = 0x118;
    pub const OS_MINOR_VERSION: u64 = 0x11C;
    pub const OS_BUILD_NUMBER: u64 = 0x120;
    pub const OS_PLATFORM_ID: u64 = 0x124;
    pub const TEB_OFFSET_IN_TEB_STRUCT: u64 = 0x30;
}

pub mod teb {
    pub const SEH_FRAME_LIST: u64 = 0x00;
    pub const STACK_BASE: u64 = 0x08;
    pub const STACK_LIMIT: u64 = 0x10;
    pub const CLIENT_ID: u64 = 0x40;
    pub const PEB: u64 = 0x60;
    pub const LAST_ERROR: u64 = 0x68;
    pub const TLS_SLOTS: u64 = 0x1480;
}

/// What the loader reports, per personality, after laying out a process's stack.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StackLayout {
    pub stack_top: u64,
    pub entry_sp: u64,
    pub argc: usize,
    pub env_count: usize,
    pub auxv_entries: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_block_matches_formula() {
        let s = LinuxStartupStack::new(
            alloc::vec![b"ls".to_vec(), b"-l".to_vec()],
            alloc::vec![b"HOME=/root".to_vec()],
        );
        // argc + argv + NULL + envp + NULL + auxv + AT_NULL pair
        assert_eq!(s.pointer_block_len(), 8 + 16 + 8 + 8 + 8 + 0 + 16);
    }

    #[test]
    fn peb_offsets_are_sane() {
        assert!(peb::PROCESS_PARAMETERS < 0x100);
        assert!(teb::PEB > teb::CLIENT_ID);
    }
}
