//! A runnable core: namespace, kernel, and one process in one personality.

use std::path::Path;

use moos_abi::call::CallFrame;
use moos_abi::error::CoreResult;
use moos_abi::mem::FlatMemory;
use moos_abi::personality::Personality;
use moos_core::Kernel;
use moos_personality::{dispatch, Trace};
use moos_vfs::{memfs::MemFs, namespace::MountOpts, Vfs};

use crate::hostfs::HostFs;

/// Size of the scratch user-memory window used to marshal call arguments.
const SCRATCH: usize = 0x1_0000;
pub const SCRATCH_BASE: u64 = 0x0000_7f00_0000_0000;

pub struct Session {
    pub kernel: Kernel,
    pub pid: u32,
    pub personality: Personality,
    /// Where the process thinks it is, already in system space.
    pub cwd: String,
    scratch: FlatMemory,
}

impl Session {
    /// Opens a session whose system root is `root` on the host.
    pub fn new(root: &Path, personality: Personality) -> Self {
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(HostFs::new(root)), MountOpts::labelled("host"));

        // The Windows volume view of the same tree. In a real installation this is a
        // separate NTFS volume; the namespace does not care which.
        vfs.mount(
            "/win/c",
            Box::new(HostFs::new(root).case_insensitive(true)),
            MountOpts::labelled("host as C:").case_insensitive(true),
        );

        // Device namespace: the names Win32 treats as devices rather than files.
        let mut devices = MemFs::new();
        for name in ["nul", "con", "conin$", "conout$", "com1", "lpt1", "physicaldrive0"] {
            let _ = devices.device(&format!("/{name}"));
        }
        vfs.mount("/sys/devices", Box::new(devices), MountOpts::labelled("devices").read_only());

        let mut kernel = Kernel::new(vfs);
        let cwd = match personality {
            Personality::Windows => "/win/c".to_string(),
            _ => "/".to_string(),
        };
        let pid = kernel.processes.create(personality, "session", &cwd);
        kernel.processes.set_current(pid).ok();
        kernel.seed_random(0x1234_5678_9abc_def0 ^ pid as u64);

        Session {
            kernel,
            pid,
            personality,
            cwd,
            scratch: FlatMemory::new(SCRATCH_BASE, SCRATCH),
        }
    }

    /// A session over the host's real root.
    pub fn host(personality: Personality) -> Self {
        Session::new(Path::new("/"), personality)
    }

    pub fn scratch(&mut self) -> &mut FlatMemory {
        &mut self.scratch
    }

    /// Writes a NUL-terminated UTF-8 path into the scratch window.
    pub fn cstr(&mut self, s: &str) -> u64 {
        self.scratch.push_cstr(s)
    }

    /// Writes UTF-16LE text and returns its address.
    pub fn utf16(&mut self, s: &str) -> u64 {
        let addr = self.scratch.base + self.scratch.bytes.len() as u64;
        for unit in s.encode_utf16() {
            self.scratch.bytes.extend_from_slice(&unit.to_le_bytes());
        }
        self.scratch.bytes.extend_from_slice(&0u16.to_le_bytes());
        addr
    }

    /// Builds a `UNICODE_STRING` naming `text` (whose UTF-16 length is `bytes`).
    pub fn unicode_string(&mut self, text_addr: u64, bytes: u16) -> u64 {
        let addr = self.scratch.base + self.scratch.bytes.len() as u64;
        let mut buf = [0u8; 16];
        buf[0..2].copy_from_slice(&bytes.to_le_bytes());
        buf[2..4].copy_from_slice(&bytes.to_le_bytes());
        buf[8..16].copy_from_slice(&text_addr.to_le_bytes());
        self.scratch.bytes.extend_from_slice(&buf);
        addr
    }

    /// Builds `OBJECT_ATTRIBUTES` pointing at a `UNICODE_STRING`.
    pub fn object_attributes(&mut self, name_ptr: u64) -> u64 {
        let addr = self.scratch.base + self.scratch.bytes.len() as u64;
        let mut buf = [0u8; 48];
        buf[0..4].copy_from_slice(&48u32.to_le_bytes());
        buf[16..24].copy_from_slice(&name_ptr.to_le_bytes());
        self.scratch.bytes.extend_from_slice(&buf);
        addr
    }

    /// Runs one syscall through the personality and returns what the application sees.
    pub fn call(&mut self, frame: CallFrame) -> (u64, Trace) {
        let Session { kernel, pid, personality, cwd, scratch, .. } = self;
        dispatch(kernel, *personality, *pid, cwd, frame, scratch)
    }

    /// Translates a path the way this session's personality would.
    pub fn resolve(&self, raw: &str) -> CoreResult<(String, moos_vfs::Meta)> {
        let (system, resolved) = self.kernel.vfs.lookup(self.personality, raw, &self.cwd)?;
        Ok((system, resolved.meta))
    }

    /// Directory listing in the personality's own spelling of `raw`.
    pub fn list(&self, raw: &str) -> CoreResult<Vec<(String, moos_vfs::DirEntry)>> {
        let (system, _) = self.resolve(raw)?;
        let entries = self.kernel.vfs.read_dir(&system)?;
        Ok(entries.into_iter().map(|e| (system.clone(), e)).collect())
    }
}
