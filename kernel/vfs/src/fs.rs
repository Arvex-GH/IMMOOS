//! The filesystem interface every backend implements.
//!
//! Deliberately small: node metadata, directory listing, byte-range I/O, namespace
//! mutation, symlinks, and sync. Attributes, ACLs, streams, xattrs and friends are
//! *personality-visible* decorations layered on top, not core concepts.

use alloc::string::String;
use alloc::vec::Vec;

use moos_abi::error::CoreResult;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    File,
    Directory,
    Symlink,
    Device,
    Socket,
    Pipe,
    Other,
}

impl Default for Kind {
    fn default() -> Self {
        Kind::Other
    }
}

impl Kind {
    pub const fn is_dir(self) -> bool {
        matches!(self, Kind::Directory)
    }

    pub const fn name(self) -> &'static str {
        match self {
            Kind::File => "file",
            Kind::Directory => "dir",
            Kind::Symlink => "link",
            Kind::Device => "device",
            Kind::Socket => "socket",
            Kind::Pipe => "pipe",
            Kind::Other => "other",
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct Meta {
    pub kind: Kind,
    pub size: u64,
    pub readonly: bool,
}

impl Meta {
    pub fn dir() -> Self {
        Meta { kind: Kind::Directory, size: 0, readonly: false }
    }

    pub fn file(size: u64) -> Self {
        Meta { kind: Kind::File, size, readonly: false }
    }
}

#[derive(Clone, Debug)]
pub struct DirEntry {
    pub name: String,
    pub kind: Kind,
    pub size: u64,
}

/// A mounted filesystem. Paths are component slices relative to the mount point.
pub trait Filesystem {
    fn lookup(&self, path: &[String]) -> CoreResult<Meta>;
    fn read_dir(&self, path: &[String]) -> CoreResult<Vec<DirEntry>>;
    fn read_at(&self, path: &[String], off: u64, buf: &mut [u8]) -> CoreResult<usize>;
    fn write_at(&mut self, path: &[String], off: u64, data: &[u8]) -> CoreResult<usize>;
    fn create(&mut self, path: &[String], dir: bool) -> CoreResult<()>;
    fn remove(&mut self, path: &[String], is_dir: bool) -> CoreResult<()>;
    fn rename(&mut self, from: &[String], to: &[String]) -> CoreResult<()>;
    fn read_link(&self, path: &[String]) -> CoreResult<String>;
    fn sync(&mut self, path: &[String]) -> CoreResult<()>;

    /// True for NTFS/HFS-style volumes, where `README` and `readme` are one file.
    fn case_insensitive(&self) -> bool {
        false
    }
}

/// Convenience for backends: a whole small file in one call.
pub fn read_to_end(fs: &dyn Filesystem, path: &[String]) -> CoreResult<Vec<u8>> {
    let meta = fs.lookup(path)?;
    let mut out = alloc::vec![0u8; meta.size as usize];
    let mut done = 0usize;
    while done < out.len() {
        let n = fs.read_at(path, done as u64, &mut out[done..])?;
        if n == 0 {
            break;
        }
        done += n;
    }
    out.truncate(done);
    Ok(out)
}
