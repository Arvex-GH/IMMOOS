//! Per-personality start-up records.
//!
//! A process is only "native" if its C runtime finds the world it expects on entry.
//! These builders produce that world byte for byte: the Linux `argc/argv/envp/auxv`
//! stack, Darwin's `apple[]` vector with a stack canary, and the Windows PEB/TEB pair
//! with `RTL_USER_PROCESS_PARAMETERS`.
//!
//! Everything here is laid out by writing bytes into a buffer, so the same code runs
//! on the host in tests and in the kernel against a physical frame.

use alloc::string::String;
use alloc::vec::Vec;

use moos_abi::aux::{apple, at, AppleStartupVector, LinuxStartupStack, StackLayout};
use moos_abi::personality::Dialect;

/// A prepared stack region: `bytes[0]` lives at `sp`.
#[derive(Clone, Debug)]
pub struct StackImage {
    pub bytes: Vec<u8>,
    pub sp: u64,
    pub top: u64,
    pub layout: StackLayout,
}

fn align_up(v: u64, a: u64) -> u64 {
    if a <= 1 { v } else { v.div_ceil(a) * a }
}

/// Linux: `argc, argv[argc], NULL, envp[n], NULL, auxv, AT_NULL`, strings above.
pub fn linux(
    start: &LinuxStartupStack,
    execfn: &str,
    auxv: &[(u64, u64)],
    random: [u8; 16],
    top: u64,
) -> StackImage {
    let mut strings: Vec<u8> = Vec::new();
    let mut offsets: Vec<u64> = Vec::new();
    let push = |s: &[u8], strings: &mut Vec<u8>, offsets: &mut Vec<u64>| {
        offsets.push(strings.len() as u64);
        strings.extend_from_slice(s);
        strings.push(0);
    };
    for a in &start.argv {
        push(a, &mut strings, &mut offsets);
    }
    let argv_len = start.argv.len();
    for e in &start.envp {
        push(e, &mut strings, &mut offsets);
    }
    push(execfn.as_bytes(), &mut strings, &mut offsets);
    let execfn_off = *offsets.last().unwrap();

    let mut aux: Vec<(u64, u64)> = Vec::new();
    aux.extend_from_slice(auxv);
    aux.push((at::EXECFN, 0)); // patched below
    aux.push((at::NULL, 0));

    let ptr_words = 1 + argv_len + 1 + start.envp.len() + 1 + aux.len() * 2;
    let ptr_len = (ptr_words * 8) as u64;
    // Alignment padding sits at the top of the region, above the strings: the stack
    // pointer must land exactly on the argc word.
    let raw = ptr_len + 16 + strings.len() as u64;
    let len = align_up(raw, 16);
    let base = top - len;

    let mut bytes = alloc::vec![0u8; len as usize];
    let random_addr = base + ptr_len;
    let strings_addr = random_addr + 16;
    bytes[ptr_len as usize..ptr_len as usize + 16].copy_from_slice(&random);
    bytes[ptr_len as usize + 16..ptr_len as usize + 16 + strings.len()].copy_from_slice(&strings);

    let mut w = 0usize;
    let put = |bytes: &mut Vec<u8>, w: &mut usize, v: u64| {
        bytes[*w..*w + 8].copy_from_slice(&v.to_le_bytes());
        *w += 8;
    };
    put(&mut bytes, &mut w, argv_len as u64);
    for i in 0..argv_len {
        put(&mut bytes, &mut w, strings_addr + offsets[i]);
    }
    put(&mut bytes, &mut w, 0);
    for i in 0..start.envp.len() {
        put(&mut bytes, &mut w, strings_addr + offsets[argv_len + i]);
    }
    put(&mut bytes, &mut w, 0);
    for (key, value) in &aux {
        let value = if *key == at::EXECFN { strings_addr + execfn_off } else { *value };
        put(&mut bytes, &mut w, *key);
        put(&mut bytes, &mut w, value);
    }

    StackImage {
        bytes,
        sp: base,
        top,
        layout: StackLayout {
            stack_top: top,
            entry_sp: base,
            argc: argv_len,
            env_count: start.envp.len(),
            auxv_entries: aux.len(),
        },
    }
}

/// Darwin: `argc` + argv/envp vectors plus the separate `apple[]` word vector,
/// which is where libSystem reads the stack canary before `main` runs.
pub fn darwin(v: &AppleStartupVector, top: u64) -> StackImage {
    let mut strings: Vec<u8> = Vec::new();
    let mut offsets: Vec<u64> = Vec::new();
    let push = |s: &[u8], strings: &mut Vec<u8>, offsets: &mut Vec<u64>| {
        offsets.push(strings.len() as u64);
        strings.extend_from_slice(s);
        strings.push(0);
    };
    push(&v.exec_path, &mut strings, &mut offsets);
    let exec_off = offsets[0];
    for a in &v.argv {
        push(a, &mut strings, &mut offsets);
    }
    for e in &v.envp {
        push(e, &mut strings, &mut offsets);
    }

    // apple[] entries are three words: {type, pad, value}.
    let apple_entries: u64 = 6;
    let argv_vec_words = (v.argv.len() + 1) as u64;
    let envp_vec_words = (v.envp.len() + 1) as u64;
    let words = 1 /* argc */
        + argv_vec_words
        + envp_vec_words
        + apple_entries * 3;
    let ptr_len = (words * 8) as u64;
    let raw = ptr_len + strings.len() as u64;
    let len = align_up(raw, 16);
    let base = top - len;
    let mut bytes = alloc::vec![0u8; len as usize];
    let strings_addr = base + ptr_len;
    bytes[ptr_len as usize..ptr_len as usize + strings.len()].copy_from_slice(&strings);

    let argv_vec_addr = base + 8;
    let envp_vec_addr = argv_vec_addr + argv_vec_words * 8;

    let mut w = 0usize;
    let put = |bytes: &mut Vec<u8>, w: &mut usize, val: u64| {
        bytes[*w..*w + 8].copy_from_slice(&val.to_le_bytes());
        *w += 8;
    };
    put(&mut bytes, &mut w, v.argv.len() as u64);
    for i in 0..v.argv.len() {
        put(&mut bytes, &mut w, strings_addr + offsets[1 + i]);
    }
    put(&mut bytes, &mut w, 0);
    for i in 0..v.envp.len() {
        put(&mut bytes, &mut w, strings_addr + offsets[1 + v.argv.len() + i]);
    }
    put(&mut bytes, &mut w, 0);

    let apple = |bytes: &mut Vec<u8>, w: &mut usize, kind: u32, value: u64| {
        bytes[*w..*w + 4].copy_from_slice(&kind.to_le_bytes());
        bytes[*w + 4..*w + 8].copy_from_slice(&0u32.to_le_bytes());
        bytes[*w + 8..*w + 16].copy_from_slice(&value.to_le_bytes());
        *w += 16;
    };
    apple(&mut bytes, &mut w, apple::EXEC_PATH, strings_addr + exec_off);
    apple(&mut bytes, &mut w, apple::ARGC, v.argv.len() as u64);
    apple(&mut bytes, &mut w, apple::ARGV, argv_vec_addr);
    apple(&mut bytes, &mut w, apple::ENVP, envp_vec_addr);
    apple(&mut bytes, &mut w, apple::FLAGS, v.apple_flags);
    apple(&mut bytes, &mut w, apple::STACK_GUARD, v.stack_guard);
    // Sentinel.
    apple(&mut bytes, &mut w, 0, 0);

    StackImage {
        bytes,
        sp: base,
        top,
        layout: StackLayout {
            stack_top: top,
            entry_sp: base,
            argc: v.argv.len(),
            env_count: v.envp.len(),
            auxv_entries: apple_entries as usize,
        },
    }
}

/// Windows: the PEB the loader hands to `ntdll`, plus the `RTL_USER_PROCESS_PARAMETERS`
/// block it points at. Offsets come from [`moos_abi::aux::peb`]; the block layout is
/// written here in one place so personality code never hard-codes it.
pub mod nt {
    use alloc::vec::Vec;
    use moos_abi::aux::peb;

    pub const PEB_SIZE: usize = 0x200;
    pub const PARAMS_SIZE: usize = 0x100;

    /// `RTL_USER_PROCESS_PARAMETERS` field offsets, as written by [`params`].
    pub mod params {
        pub const MAXIMUM_LENGTH: usize = 0x00;
        pub const LENGTH: usize = 0x04;
        pub const FLAGS: usize = 0x08;
        pub const CONSOLE_HANDLE: usize = 0x10;
        pub const STDIN: usize = 0x20;
        pub const STDOUT: usize = 0x28;
        pub const STDERR: usize = 0x30;
        pub const CURRENT_DIR: usize = 0x38;
        pub const CURRENT_DIR_HANDLE: usize = 0x50;
        pub const DLL_PATH: usize = 0x60;
        pub const IMAGE_PATH: usize = 0x70;
        pub const COMMAND_LINE: usize = 0x80;
        pub const ENVIRONMENT: usize = 0x90;
    }

    /// A UNICODE_STRING: `{ Length: u16, MaximumLength: u16, pad: u32, Buffer: *u16 }`.
    pub const UNICODE_STRING_SIZE: usize = 16;

    fn write_u64(buf: &mut [u8], off: usize, v: u64) {
        buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Writes a UNICODE_STRING header pointing at `buffer_addr`.
    pub fn unicode_string(buf: &mut [u8], off: usize, bytes: u16, buffer_addr: u64) {
        buf[off..off + 2].copy_from_slice(&bytes.to_le_bytes());
        buf[off + 2..off + 4].copy_from_slice(&(bytes + 2).to_le_bytes());
        write_u32(buf, off + 4, 0);
        write_u64(buf, off + 8, buffer_addr);
    }

    /// The PEB a fresh Win32 process sees.
    pub fn peb(
        image_base: u64,
        params_addr: u64,
        ldr_addr: u64,
        process_id: u64,
        os_build: u16,
    ) -> Vec<u8> {
        let mut b = alloc::vec![0u8; PEB_SIZE];
        write_u64(&mut b, peb::IMAGE_BASE_ADDRESS as usize, image_base);
        write_u64(&mut b, peb::LDR as usize, ldr_addr);
        write_u64(&mut b, peb::PROCESS_PARAMETERS as usize, params_addr);
        // Windows 10 2004-era version tuple: what most shims branch on.
        write_u32(&mut b, peb::OS_MAJOR_VERSION as usize, 10);
        write_u32(&mut b, peb::OS_MINOR_VERSION as usize, 0);
        write_u32(&mut b, peb::OS_BUILD_NUMBER as usize, os_build as u32);
        write_u32(&mut b, peb::OS_PLATFORM_ID as usize, 2); // VER_PLATFORM_WIN32_NT
        write_u32(&mut b, 0x20 + 0x10, process_id as u32); // ProcessParameters-free spare
        b
    }

    /// The `RTL_USER_PROCESS_PARAMETERS` block.
    pub fn params(
        image_path_bytes: u16,
        image_path_addr: u64,
        cmdline_bytes: u16,
        cmdline_addr: u64,
        env_bytes: u16,
        env_addr: u64,
        cwd_bytes: u16,
        cwd_addr: u64,
    ) -> Vec<u8> {
        let mut b = alloc::vec![0u8; PARAMS_SIZE];
        write_u32(&mut b, params::MAXIMUM_LENGTH, PARAMS_SIZE as u32);
        write_u32(&mut b, params::LENGTH, PARAMS_SIZE as u32);
        write_u32(&mut b, params::FLAGS, 0x6001); // debugged | inherits handles | ...
        unicode_string(&mut b, params::CURRENT_DIR, cwd_bytes, cwd_addr);
        unicode_string(&mut b, params::IMAGE_PATH, image_path_bytes, image_path_addr);
        unicode_string(&mut b, params::COMMAND_LINE, cmdline_bytes, cmdline_addr);
        unicode_string(&mut b, params::ENVIRONMENT, env_bytes, env_addr);
        b
    }

    /// Encode UTF-8 as the UTF-16LE the NT personality passes around.
    pub fn wide(s: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(s.len() * 2);
        for unit in s.encode_utf16() {
            out.extend_from_slice(&unit.to_le_bytes());
        }
        out
    }
}

/// Line terminator a personality's tooling expects when it prints.
pub fn newline(p: Dialect) -> &'static [u8] {
    p.line_terminator()
}

/// Convenience: build a Linux startup stack for a simple program.
pub fn simple_linux(argv: &[&str], top: u64) -> StackImage {
    let stack = LinuxStartupStack::new(
        argv.iter().map(|s| s.as_bytes().to_vec()).collect(),
        Vec::new(),
    );
    linux(&stack, argv.first().copied().unwrap_or(""), &[], [0x5a; 16], top)
}

/// Debug helper: `String` from a byte slice, lossily.
pub fn lossy(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use moos_abi::aux::AppleStartupVector;

    #[test]
    fn linux_stack_has_argc_argv_envp_auxv() {
        let stack = LinuxStartupStack::new(
            alloc::vec![b"/bin/sh".to_vec(), b"-c".to_vec(), b"echo hi".to_vec()],
            alloc::vec![b"HOME=/root".to_vec(), b"PATH=/bin".to_vec()],
        );
        let img = linux(&stack, "/bin/sh", &[(at::PAGESZ, 4096), (at::UID, 0)], [7u8; 16], 0x7fff_ffff_f000);
        assert_eq!(img.sp % 16, 0);
        assert_eq!(img.layout.argc, 3);
        assert_eq!(img.layout.env_count, 2);
        assert_eq!(img.layout.auxv_entries, 4);

        let read_u64 = |addr: u64| -> u64 {
            let off = (addr - img.sp) as usize;
            u64::from_le_bytes(img.bytes[off..off + 8].try_into().unwrap())
        };
        assert_eq!(read_u64(img.sp), 3, "argc");
        let argv0 = read_u64(img.sp + 8);
        let off = (argv0 - img.sp) as usize;
        assert_eq!(&img.bytes[off..off + 7], b"/bin/sh");
        // Walk to the auxv and confirm AT_PAGESZ survived.
        let mut p = img.sp + 8 * (1 + 3 + 1 + 2 + 1);
        let mut saw_pagesz = false;
        loop {
            let key = read_u64(p);
            let val = read_u64(p + 8);
            if key == at::NULL {
                break;
            }
            if key == at::PAGESZ {
                assert_eq!(val, 4096);
                saw_pagesz = true;
            }
            p += 16;
        }
        assert!(saw_pagesz);
        let _ = &mut p;
    }

    #[test]
    fn darwin_vector_carries_canary() {
        let v = AppleStartupVector {
            exec_path: b"/bin/ls".to_vec(),
            argv: alloc::vec![b"/bin/ls".to_vec(), b"-l".to_vec()],
            envp: alloc::vec![b"TERM=xterm".to_vec()],
            apple_flags: 0x1000,
            stack_guard: 0xdead_beef,
            ptr_munge: 0,
        };
        let img = darwin(&v, 0x7ff7_0000_0000);
        assert_eq!(img.sp % 16, 0);
        assert_eq!(img.layout.argc, 2);
        let read_u64 = |addr: u64| -> u64 {
            let off = (addr - img.sp) as usize;
            u64::from_le_bytes(img.bytes[off..off + 8].try_into().unwrap())
        };
        assert_eq!(read_u64(img.sp), 2);
        // Find the apple[] STACK_GUARD entry.
        let mut found = false;
        for i in 0..img.bytes.len() / 8 {
            let off = i * 8;
            if off + 16 > img.bytes.len() {
                break;
            }
            let kind = u32::from_le_bytes(img.bytes[off..off + 4].try_into().unwrap());
            if kind == apple::STACK_GUARD {
                let value = u64::from_le_bytes(img.bytes[off + 8..off + 16].try_into().unwrap());
                assert_eq!(value, 0xdead_beef);
                found = true;
            }
        }
        assert!(found);
    }

    #[test]
    fn peb_records_image_base_and_version() {
        let p = nt::peb(0x1_4000_0000, 0x1000, 0x2000, 42, 19041);
        let u64_at = |off: usize| u64::from_le_bytes(p[off..off + 8].try_into().unwrap());
        assert_eq!(u64_at(0x10), 0x1_4000_0000);
        assert_eq!(u64_at(0x18), 0x2000);
        assert_eq!(u64_at(0x20), 0x1000);
        let u32_at = |off: usize| u32::from_le_bytes(p[off..off + 4].try_into().unwrap());
        assert_eq!(u32_at(0x118), 10);
        assert_eq!(u32_at(0x120), 19041);
    }

    #[test]
    fn process_params_expose_unicode_strings() {
        let b = nt::params(4, 0x100, 10, 0x200, 20, 0x300, 6, 0x400);
        let len = u16::from_le_bytes(b[0x80..0x82].try_into().unwrap());
        let buf = u64::from_le_bytes(b[0x88..0x90].try_into().unwrap());
        assert_eq!(len, 10);
        assert_eq!(buf, 0x200);
        assert_eq!(nt::wide("hi"), alloc::vec![b'h', 0, b'i', 0]);
    }
}
