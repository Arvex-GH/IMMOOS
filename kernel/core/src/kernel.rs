//! The kernel: object store, process table, scheduler, clock, and the one
//! implementation of [`Syscalls`] that every personality funnels into.

use alloc::string::ToString;
use alloc::vec::Vec;

use moos_abi::call::CoreCall;
use moos_abi::error::{CoreError, CoreResult};
use moos_vfs::Vfs;

use crate::dispatch::{CallCtx, Syscalls};
use crate::object::{
    kind_code, stat_record, DirectoryObject, FileObject, ObjRef, Object, OpenFlags,
};
use crate::process::ProcessTable;
use crate::sched::Scheduler;

// --- object store ---------------------------------------------------------------

#[derive(Clone, Debug)]
struct Slot {
    generation: u32,
    object: Option<Object>,
}

/// Generation-tagged object table.
#[derive(Clone, Debug, Default)]
pub struct ObjectStore {
    slots: Vec<Slot>,
}

impl ObjectStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, object: Object) -> ObjRef {
        for i in 0..self.slots.len() {
            if self.slots[i].object.is_none() {
                return self.insert_at(i, object);
            }
        }
        self.slots.push(Slot { generation: 1, object: None });
        let id = self.slots.len() - 1;
        self.insert_at(id, object)
    }

    fn insert_at(&mut self, id: usize, object: Object) -> ObjRef {
        let slot = &mut self.slots[id];
        slot.object = Some(object);
        ObjRef { id: id as u32, generation: slot.generation }
    }

    pub fn get(&self, r: ObjRef) -> CoreResult<&Object> {
        let slot = self.slots.get(r.id as usize).ok_or(CoreError::InvalidHandle)?;
        if slot.generation != r.generation {
            return Err(CoreError::StaleHandle);
        }
        slot.object.as_ref().ok_or(CoreError::StaleHandle)
    }

    pub fn get_mut(&mut self, r: ObjRef) -> CoreResult<&mut Object> {
        let slot = self.slots.get_mut(r.id as usize).ok_or(CoreError::InvalidHandle)?;
        if slot.generation != r.generation {
            return Err(CoreError::StaleHandle);
        }
        slot.object.as_mut().ok_or(CoreError::StaleHandle)
    }

    pub fn remove(&mut self, r: ObjRef) -> CoreResult<Object> {
        let slot = self.slots.get_mut(r.id as usize).ok_or(CoreError::InvalidHandle)?;
        if slot.generation != r.generation {
            return Err(CoreError::StaleHandle);
        }
        let object = slot.object.take().ok_or(CoreError::StaleHandle)?;
        slot.generation = slot.generation.wrapping_add(1).max(1);
        Ok(object)
    }

    pub fn live(&self) -> usize {
        self.slots.iter().filter(|s| s.object.is_some()).count()
    }
}

// --- kernel ---------------------------------------------------------------------

#[derive(Clone, Debug, Default)]
pub struct Stats {
    pub calls: u64,
    pub bytes_read: u64,
    pub bytes_written: u64,
    pub handles_opened: u64,
}

pub struct Kernel {
    pub vfs: Vfs,
    pub objects: ObjectStore,
    pub processes: ProcessTable,
    pub sched: Scheduler,
    /// Nanoseconds since boot.
    pub clock_ns: u64,
    pub stats: Stats,
    rng: u64,
}

impl Kernel {
    pub fn new(vfs: Vfs) -> Self {
        Kernel {
            vfs,
            objects: ObjectStore::new(),
            processes: ProcessTable::new(),
            sched: Scheduler::new(),
            clock_ns: 0,
            stats: Stats::default(),
            // Seeded by the boot loader from the platform's entropy source.
            rng: 0x9e37_79b9_7f4a_7c15,
        }
    }

    pub fn seed_random(&mut self, seed: u64) {
        self.rng = seed | 1;
    }

    /// xorshift64*: good enough to prove the plumbing; the boot path will mix in RDRAND.
    pub fn random_u64(&mut self) -> u64 {
        let mut x = self.rng;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.rng = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    pub fn advance(&mut self, ns: u64) {
        self.clock_ns = self.clock_ns.saturating_add(ns);
    }

    pub fn open_file(&mut self, pid: u32, system_path: &str, flags: OpenFlags) -> CoreResult<u64> {
        let meta = match self.vfs.stat(system_path) {
            Ok(m) => m,
            Err(CoreError::NotFound) | Err(CoreError::PathNotFound) if flags.create => {
                self.vfs.create(system_path, false)?;
                self.vfs.stat(system_path)?
            }
            Err(e) => return Err(e),
        };

        let object = if meta.kind.is_dir() {
            Object::Directory(DirectoryObject { system_path: system_path.to_string(), cursor: 0 })
        } else {
            if flags.truncate {
                self.vfs.write_at(system_path, 0, &[])?;
            }
            Object::File(FileObject {
                system_path: system_path.to_string(),
                offset: if flags.append { meta.size } else { 0 },
                flags,
            })
        };

        let reference = self.objects.insert(object);
        let handle = self.processes.get_mut(pid)?.handles.install(reference, flags.bits());
        self.stats.handles_opened += 1;
        Ok(handle)
    }
}

impl Syscalls for Kernel {
    fn call(&mut self, ctx: &mut CallCtx<'_>) -> CoreResult<u64> {
        self.stats.calls += 1;
        match ctx.call {
            CoreCall::Open => {
                let path = ctx.path.clone().ok_or(CoreError::InvalidArgument)?;
                let flags = OpenFlags::from_bits(ctx.arg(0) as u32);
                self.open_file(ctx.process, &path, flags)
            }

            CoreCall::Read => {
                let handle = ctx.arg(0);
                let ptr = ctx.arg(1);
                let len = ctx.arg(2).min(1 << 20) as usize;
                let reference = self.processes.get(ctx.process)?.handles.get(handle)?.object;
                let (path, offset) = match self.objects.get(reference)? {
                    Object::File(f) => (f.system_path.clone(), f.offset),
                    Object::Directory(_) => return Err(CoreError::IsDirectory),
                    _ => return Err(CoreError::InvalidArgument),
                };
                if len == 0 {
                    return Ok(0);
                }
                let mut buf = alloc::vec![0u8; len];
                let n = self.vfs.read_at(&path, offset, &mut buf)?;
                ctx.mem.write(ptr, &buf[..n])?;
                if let Object::File(f) = self.objects.get_mut(reference)? {
                    f.offset += n as u64;
                }
                self.stats.bytes_read += n as u64;
                Ok(n as u64)
            }

            CoreCall::Write => {
                let handle = ctx.arg(0);
                let ptr = ctx.arg(1);
                let len = ctx.arg(2).min(1 << 20) as usize;
                let reference = self.processes.get(ctx.process)?.handles.get(handle)?.object;
                let (path, offset) = match self.objects.get(reference)? {
                    Object::File(f) => (f.system_path.clone(), f.offset),
                    Object::Directory(_) => return Err(CoreError::IsDirectory),
                    _ => return Err(CoreError::InvalidArgument),
                };
                let mut buf = alloc::vec![0u8; len];
                ctx.mem.read(ptr, &mut buf)?;
                let n = self.vfs.write_at(&path, offset, &buf)?;
                if let Object::File(f) = self.objects.get_mut(reference)? {
                    f.offset += n as u64;
                }
                self.stats.bytes_written += n as u64;
                Ok(n as u64)
            }

            CoreCall::Seek => {
                let handle = ctx.arg(0);
                let offset = ctx.arg(1) as i64;
                let whence = ctx.arg(2);
                let reference = self.processes.get(ctx.process)?.handles.get(handle)?.object;
                let (path, current) = match self.objects.get(reference)? {
                    Object::File(f) => (f.system_path.clone(), f.offset),
                    _ => return Err(CoreError::InvalidArgument),
                };
                let size = self.vfs.stat(&path)?.size;
                let base = match whence {
                    0 => 0i64,
                    1 => current as i64,
                    2 => size as i64,
                    _ => return Err(CoreError::InvalidArgument),
                };
                let newpos = base.checked_add(offset).ok_or(CoreError::Overflow)?;
                if newpos < 0 {
                    return Err(CoreError::InvalidArgument);
                }
                if let Object::File(f) = self.objects.get_mut(reference)? {
                    f.offset = newpos as u64;
                }
                Ok(newpos as u64)
            }

            CoreCall::Close => {
                let handle = ctx.arg(0);
                let entry = self.processes.get_mut(ctx.process)?.handles.remove(handle)?;
                self.objects.remove(entry.object)?;
                Ok(0)
            }

            CoreCall::Stat => {
                // `fstat` passes a handle instead of a path.
                let path = match &ctx.path {
                    Some(p) => p.clone(),
                    None => {
                        let handle = ctx.arg(1);
                        let reference = self.processes.get(ctx.process)?.handles.get(handle)?.object;
                        match self.objects.get(reference)? {
                            Object::File(f) => f.system_path.clone(),
                            Object::Directory(d) => d.system_path.clone(),
                            _ => return Err(CoreError::InvalidArgument),
                        }
                    }
                };
                let meta = self.vfs.stat(&path)?;
                let out = ctx.arg(0);
                write_u64(ctx, out + stat_record::KIND as u64, kind_code(meta.kind))?;
                write_u64(ctx, out + stat_record::SIZE as u64, meta.size)?;
                write_u64(ctx, out + stat_record::READONLY as u64, meta.readonly as u64)?;
                write_u64(ctx, out + stat_record::RESERVED as u64, 0)?;
                Ok(stat_record::SIZE_BYTES as u64)
            }

            CoreCall::ReadDir => {
                // Either a translated path (stat-style calls) or an open directory
                // handle (getdents-style calls) can name the directory.
                let path = match &ctx.path {
                    Some(p) => p.clone(),
                    None => {
                        let handle = ctx.arg(2);
                        let reference = self.processes.get(ctx.process)?.handles.get(handle)?.object;
                        match self.objects.get(reference)? {
                            Object::Directory(d) => d.system_path.clone(),
                            _ => return Err(CoreError::NotDirectory),
                        }
                    }
                };
                let entries = self.vfs.read_dir(&path)?;
                let out = ctx.arg(0);
                let cap = ctx.arg(1) as usize;
                let mut buf: Vec<u8> = Vec::new();
                for e in &entries {
                    buf.extend_from_slice(e.name.as_bytes());
                    buf.push(0);
                    if buf.len() >= cap {
                        break;
                    }
                }
                if buf.len() > cap {
                    buf.truncate(cap);
                }
                ctx.mem.write(out, &buf)?;
                Ok(entries.len() as u64)
            }

            CoreCall::CreateDir => {
                let path = ctx.path.clone().ok_or(CoreError::InvalidArgument)?;
                self.vfs.create(&path, true)?;
                Ok(0)
            }

            CoreCall::Unlink => {
                let path = ctx.path.clone().ok_or(CoreError::InvalidArgument)?;
                self.vfs.remove(&path, false)?;
                Ok(0)
            }

            CoreCall::RemoveDir => {
                let path = ctx.path.clone().ok_or(CoreError::InvalidArgument)?;
                self.vfs.remove(&path, true)?;
                Ok(0)
            }

            CoreCall::Rename => Err(CoreError::NotImplemented),

            CoreCall::ClockGet => Ok(self.clock_ns),

            CoreCall::RandomBytes => {
                let ptr = ctx.arg(0);
                let len = ctx.arg(1).min(4096) as usize;
                let mut buf = alloc::vec![0u8; len];
                let mut filled = 0;
                while filled < len {
                    let word = self.random_u64().to_le_bytes();
                    let n = (len - filled).min(8);
                    buf[filled..filled + n].copy_from_slice(&word[..n]);
                    filled += n;
                }
                ctx.mem.write(ptr, &buf)?;
                Ok(len as u64)
            }

            CoreCall::ThreadYield => {
                self.sched.yield_current();
                Ok(0)
            }

            CoreCall::ProcessExit | CoreCall::ThreadExit => {
                let code = ctx.arg(0) as i32;
                self.processes.kill(ctx.process, code)?;
                Ok(0)
            }

            CoreCall::Nop => Ok(0),
            _ => Err(CoreError::NotImplemented),
        }
    }
}

fn write_u64(ctx: &mut CallCtx<'_>, addr: u64, value: u64) -> CoreResult<()> {
    ctx.mem.write(addr, &value.to_le_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::object::OpenFlags;
    use alloc::boxed::Box;
    use alloc::string::String;
    use moos_abi::mem::{FlatMemory, Memory};
    use moos_abi::personality::Personality;
    use moos_vfs::{memfs::MemFs, namespace::MountOpts};

    fn kernel() -> (Kernel, u32) {
        let mut fs = MemFs::new();
        fs.write_file("/etc/hostname", b"moos\n").unwrap();
        fs.write_file("/etc/motd", b"be excellent\n").unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(fs), MountOpts::labelled("ramfs"));
        let mut k = Kernel::new(vfs);
        let pid = k.processes.create(Personality::Linux, "cat", "/");
        k.processes.set_current(pid).unwrap();
        (k, pid)
    }

    fn call(k: &mut Kernel, pid: u32, c: CoreCall, args: [u64; 6], path: Option<&str>, mem: &mut FlatMemory) -> CoreResult<u64> {
        let mut ctx = CallCtx::new(pid, c, args, mem);
        if let Some(p) = path {
            ctx = ctx.with_path(p);
        }
        k.call(&mut ctx)
    }

    #[test]
    fn open_read_close_roundtrip() {
        let (mut k, pid) = kernel();
        let mut mem = FlatMemory::new(0x1000, 4096);
        let fd = call(&mut k, pid, CoreCall::Open, [OpenFlags::READ as u64, 0, 0, 0, 0, 0], Some("/etc/hostname"), &mut mem).unwrap();
        let n = call(&mut k, pid, CoreCall::Read, [fd, 0x1000, 64, 0, 0, 0], None, &mut mem).unwrap();
        assert_eq!(n, 5);
        let mut got = [0u8; 5];
        mem.read(0x1000, &mut got).unwrap();
        assert_eq!(&got, b"moos\n");
        call(&mut k, pid, CoreCall::Close, [fd, 0, 0, 0, 0, 0], None, &mut mem).unwrap();
        assert_eq!(k.objects.live(), 0);
        // Handle is gone.
        assert!(call(&mut k, pid, CoreCall::Read, [fd, 0x1000, 64, 0, 0, 0], None, &mut mem).is_err());
    }

    #[test]
    fn handle_numbers_differ_by_personality() {
        let (mut k, lx) = kernel();
        let nt = k.processes.create(Personality::Windows, "cmd.exe", "/win/c");
        let mut mem = FlatMemory::new(0x1000, 4096);
        let a = call(&mut k, lx, CoreCall::Open, [0, 0, 0, 0, 0, 0], Some("/etc/hostname"), &mut mem).unwrap();
        let b = call(&mut k, nt, CoreCall::Open, [0, 0, 0, 0, 0, 0], Some("/etc/hostname"), &mut mem).unwrap();
        assert_eq!(a, 3, "POSIX fd starts at 3");
        assert_eq!(b % 4, 0, "NT handle is a multiple of 4");
        assert!(b >= 4);
    }

    #[test]
    fn write_and_seek() {
        let (mut k, pid) = kernel();
        let mut mem = FlatMemory::new(0x1000, 0x4000);

        // Creating below a directory that does not exist must fail.
        let missing = (OpenFlags::WRITE | OpenFlags::CREATE) as u64;
        assert!(call(&mut k, pid, CoreCall::Open, [missing, 0, 0, 0, 0, 0], Some("/nope/x"), &mut mem).is_err());

        k.vfs.create("/tmp", true).unwrap();
        let fd = call(&mut k, pid, CoreCall::Open, [missing, 0, 0, 0, 0, 0], Some("/tmp/x"), &mut mem).unwrap();

        mem.write(0x2000, b"hello").unwrap();
        let n = call(&mut k, pid, CoreCall::Write, [fd, 0x2000, 5, 0, 0, 0], None, &mut mem).unwrap();
        assert_eq!(n, 5);
        assert_eq!(k.vfs.read_to_end("/tmp/x").unwrap(), b"hello");

        // SEEK_SET back to the start, then read the same five bytes through the handle.
        let pos = call(&mut k, pid, CoreCall::Seek, [fd, 0, 0, 0, 0, 0], None, &mut mem).unwrap();
        assert_eq!(pos, 0);
        let n = call(&mut k, pid, CoreCall::Read, [fd, 0x3000, 16, 0, 0, 0], None, &mut mem).unwrap();
        assert_eq!(n, 5);
        let mut got = [0u8; 5];
        mem.read(0x3000, &mut got).unwrap();
        assert_eq!(&got, b"hello");
    }

    #[test]
    fn stale_object_reference_is_detected() {
        let mut store = ObjectStore::new();
        let r = store.insert(Object::Event(crate::object::EventObject { signaled: false, auto_reset: true }));
        assert!(store.get(r).is_ok());
        store.remove(r).unwrap();
        assert_eq!(store.get(r).unwrap_err(), CoreError::StaleHandle);
        let r2 = store.insert(Object::Event(crate::object::EventObject { signaled: true, auto_reset: false }));
        assert_eq!(r2.id, r.id, "slot is reused");
        assert_ne!(r2.generation, r.generation, "but its generation moved on");
        assert!(store.get(r).is_err());
        assert!(store.get(r2).is_ok());
    }

    #[test]
    fn stat_record_and_readdir() {
        let (mut k, pid) = kernel();
        let mut mem = FlatMemory::new(0x1000, 4096);
        let n = call(&mut k, pid, CoreCall::Stat, [0x1000, 0, 0, 0, 0, 0], Some("/etc/hostname"), &mut mem).unwrap();
        assert_eq!(n, 32);
        assert_eq!(mem.read_u64(0x1000).unwrap(), stat_record::KIND_FILE);
        assert_eq!(mem.read_u64(0x1008).unwrap(), 5);
        let count = call(&mut k, pid, CoreCall::ReadDir, [0x1000, 256, 0, 0, 0, 0], Some("/etc"), &mut mem).unwrap();
        assert_eq!(count, 2);
        let mut names = [0u8; 32];
        mem.read(0x1000, &mut names).unwrap();
        let text = String::from_utf8_lossy(&names).to_string();
        assert!(text.contains("hostname") && text.contains("motd"));
    }

    #[test]
    fn clock_and_random() {
        let (mut k, pid) = kernel();
        let mut mem = FlatMemory::new(0x1000, 64);
        k.advance(1_000_000);
        assert_eq!(call(&mut k, pid, CoreCall::ClockGet, [0; 6], None, &mut mem).unwrap(), 1_000_000);
        call(&mut k, pid, CoreCall::RandomBytes, [0x1000, 16, 0, 0, 0, 0], None, &mut mem).unwrap();
        let a = mem.read_u64(0x1000).unwrap();
        call(&mut k, pid, CoreCall::RandomBytes, [0x1000, 16, 0, 0, 0, 0], None, &mut mem).unwrap();
        let b = mem.read_u64(0x1000).unwrap();
        assert_ne!(a, b);
    }
}
