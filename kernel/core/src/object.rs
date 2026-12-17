//! Kernel objects.
//!
//! Everything a process can hold a handle to is an `Object`. Objects live in a
//! generation-tagged table (see [`crate::ObjectStore`]), so a handle to a freed object
//! is detected rather than silently aliasing a new one — the failure mode that makes
//! use-after-free bugs exploitable on systems that recycle handle values blindly.

use alloc::string::String;

/// Reference to a slot in the object store. `generation` changes every time the slot
/// is reused.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct ObjRef {
    pub id: u32,
    pub generation: u32,
}

impl ObjRef {
    pub const INVALID: ObjRef = ObjRef { id: u32::MAX, generation: 0 };
}

/// Personality-neutral access flags for `Open`. Personalities translate their own
/// `O_*` or `GENERIC_*` bits into these, and back.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    pub directory: bool,
    pub exclusive: bool,
}

impl OpenFlags {
    pub const READ: u32 = 1 << 0;
    pub const WRITE: u32 = 1 << 1;
    pub const CREATE: u32 = 1 << 2;
    pub const TRUNCATE: u32 = 1 << 3;
    pub const APPEND: u32 = 1 << 4;
    pub const DIRECTORY: u32 = 1 << 5;
    pub const EXCLUSIVE: u32 = 1 << 6;

    pub const fn from_bits(bits: u32) -> OpenFlags {
        OpenFlags {
            read: bits & Self::READ != 0 || bits == 0,
            write: bits & Self::WRITE != 0,
            create: bits & Self::CREATE != 0,
            truncate: bits & Self::TRUNCATE != 0,
            append: bits & Self::APPEND != 0,
            directory: bits & Self::DIRECTORY != 0,
            exclusive: bits & Self::EXCLUSIVE != 0,
        }
    }

    pub const fn bits(self) -> u32 {
        let mut b = 0;
        if self.read { b |= Self::READ; }
        if self.write { b |= Self::WRITE; }
        if self.create { b |= Self::CREATE; }
        if self.truncate { b |= Self::TRUNCATE; }
        if self.append { b |= Self::APPEND; }
        if self.directory { b |= Self::DIRECTORY; }
        if self.exclusive { b |= Self::EXCLUSIVE; }
        b
    }
}

#[derive(Clone, Debug)]
pub struct FileObject {
    /// Resolved system path; the personality already translated the caller's spelling.
    pub system_path: String,
    pub offset: u64,
    pub flags: OpenFlags,
}

#[derive(Clone, Debug)]
pub struct DirectoryObject {
    pub system_path: String,
    pub cursor: usize,
}

#[derive(Clone, Debug)]
pub struct EventObject {
    pub signaled: bool,
    pub auto_reset: bool,
}

#[derive(Clone, Debug)]
pub struct SectionObject {
    pub base: u64,
    pub size: u64,
    /// W^X-safe protection summary.
    pub read: bool,
    pub write: bool,
    pub exec: bool,
}

#[derive(Clone, Debug)]
pub struct ProcessObject {
    pub pid: u32,
}

#[derive(Clone, Debug)]
pub struct ThreadObject {
    pub tid: u32,
}

#[derive(Clone, Debug)]
pub enum Object {
    File(FileObject),
    Directory(DirectoryObject),
    Event(EventObject),
    Section(SectionObject),
    Process(ProcessObject),
    Thread(ThreadObject),
}

impl Object {
    pub const fn kind(&self) -> &'static str {
        match self {
            Object::File(_) => "file",
            Object::Directory(_) => "dir",
            Object::Event(_) => "event",
            Object::Section(_) => "section",
            Object::Process(_) => "process",
            Object::Thread(_) => "thread",
        }
    }

    pub fn as_file_mut(&mut self) -> Option<&mut FileObject> {
        match self {
            Object::File(f) => Some(f),
            _ => None,
        }
    }

    pub fn as_file(&self) -> Option<&FileObject> {
        match self {
            Object::File(f) => Some(f),
            _ => None,
        }
    }

    pub fn as_section(&self) -> Option<&SectionObject> {
        match self {
            Object::Section(s) => Some(s),
            _ => None,
        }
    }
}

/// Metadata record the `Stat` call writes into user memory.
pub mod stat_record {
    pub const KIND: usize = 0;
    pub const SIZE: usize = 8;
    pub const READONLY: usize = 16;
    pub const RESERVED: usize = 24;
    pub const SIZE_BYTES: usize = 32;

    pub const KIND_FILE: u64 = 1;
    pub const KIND_DIR: u64 = 2;
    pub const KIND_SYMLINK: u64 = 3;
    pub const KIND_DEVICE: u64 = 4;
    pub const KIND_OTHER: u64 = 9;
}

pub fn kind_code(k: moos_vfs::Kind) -> u64 {
    use moos_vfs::Kind;
    match k {
        Kind::File => stat_record::KIND_FILE,
        Kind::Directory => stat_record::KIND_DIR,
        Kind::Symlink => stat_record::KIND_SYMLINK,
        Kind::Device | Kind::Socket | Kind::Pipe => stat_record::KIND_DEVICE,
        Kind::Other => stat_record::KIND_OTHER,
    }
}
