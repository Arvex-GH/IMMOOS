//! A filesystem backend backed by the host's own tree.
//!
//! This is how the core is exercised before there is a disk driver: the namespace is
//! real, the paths are real, the bytes are real — only the storage device is borrowed.

use std::io;
use std::path::{Path, PathBuf};

use moos_abi::error::{CoreError, CoreResult};
use moos_vfs::{DirEntry, Filesystem, Kind, Meta};

pub struct HostFs {
    root: PathBuf,
    case_insensitive: bool,
}

impl HostFs {
    pub fn new(root: impl AsRef<Path>) -> Self {
        HostFs { root: root.as_ref().to_path_buf(), case_insensitive: false }
    }

    /// Present this subtree the way an NTFS or HFS+ volume behaves.
    pub fn case_insensitive(mut self, yes: bool) -> Self {
        self.case_insensitive = yes;
        self
    }

    fn path_of(&self, comps: &[String]) -> CoreResult<PathBuf> {
        let mut p = self.root.clone();
        for c in comps {
            // Components are produced by the namespace, which already removed `.` and
            // `..`; anything left that looks like traversal is rejected outright.
            if c.is_empty() || c == "." || c == ".." || c.contains('/') || c.contains('\0') {
                return Err(CoreError::NameInvalid);
            }
            p.push(c);
        }
        Ok(p)
    }

    /// Case-folding lookup for volumes that behave like NTFS.
    fn locate(&self, comps: &[String]) -> CoreResult<PathBuf> {
        let exact = self.path_of(comps)?;
        if !self.case_insensitive || exact.exists() {
            return Ok(exact);
        }
        // Walk down, folding case at each step.
        let mut p = self.root.clone();
        for c in comps {
            let direct = p.join(c);
            if direct.exists() {
                p = direct;
                continue;
            }
            let rd = std::fs::read_dir(&p).map_err(map_io)?;
            let mut found = None;
            for e in rd.flatten() {
                if e.file_name().to_string_lossy().eq_ignore_ascii_case(c) {
                    found = Some(e.path());
                    break;
                }
            }
            p = found.ok_or(CoreError::NotFound)?;
        }
        Ok(p)
    }
}

fn map_io(e: io::Error) -> CoreError {
    match e.kind() {
        io::ErrorKind::NotFound => CoreError::NotFound,
        io::ErrorKind::PermissionDenied => CoreError::AccessDenied,
        io::ErrorKind::AlreadyExists => CoreError::NameCollision,
        io::ErrorKind::IsADirectory => CoreError::IsDirectory,
        io::ErrorKind::NotADirectory => CoreError::NotDirectory,
        io::ErrorKind::DirectoryNotEmpty => CoreError::NotEmpty,
        io::ErrorKind::StorageFull => CoreError::NoSpace,
        io::ErrorKind::ReadOnlyFilesystem => CoreError::ReadOnly,
        io::ErrorKind::FileTooLarge => CoreError::Overflow,
        io::ErrorKind::InvalidInput => CoreError::InvalidArgument,
        io::ErrorKind::TimedOut => CoreError::TimedOut,
        _ => CoreError::Io,
    }
}

fn kind_of(md: &std::fs::Metadata) -> Kind {
    let ft = md.file_type();
    if ft.is_symlink() {
        Kind::Symlink
    } else if ft.is_dir() {
        Kind::Directory
    } else if ft.is_file() {
        Kind::File
    } else {
        Kind::Other
    }
}

impl Filesystem for HostFs {
    fn lookup(&self, path: &[String]) -> CoreResult<Meta> {
        let p = self.locate(path)?;
        let md = std::fs::symlink_metadata(&p).map_err(|e| match map_io(e) {
            CoreError::NotFound if !path.is_empty() => CoreError::NotFound,
            other => other,
        })?;
        let kind = kind_of(&md);
        Ok(Meta { kind, size: if kind == Kind::File { md.len() } else { 0 }, readonly: md.permissions().readonly() })
    }

    fn read_dir(&self, path: &[String]) -> CoreResult<Vec<DirEntry>> {
        let p = self.locate(path)?;
        let rd = std::fs::read_dir(&p).map_err(map_io)?;
        let mut out = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let Ok(md) = entry.metadata() else { continue };
            let kind = kind_of(&md);
            out.push(DirEntry { name, kind, size: if kind == Kind::File { md.len() } else { 0 } });
        }
        Ok(out)
    }

    fn read_at(&self, path: &[String], off: u64, buf: &mut [u8]) -> CoreResult<usize> {
        use std::io::{Read, Seek, SeekFrom};
        let p = self.locate(path)?;
        let mut f = std::fs::File::open(&p).map_err(map_io)?;
        f.seek(SeekFrom::Start(off)).map_err(map_io)?;
        let mut total = 0;
        while total < buf.len() {
            match f.read(&mut buf[total..]) {
                Ok(0) => break,
                Ok(n) => total += n,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(map_io(e)),
            }
        }
        Ok(total)
    }

    fn write_at(&mut self, path: &[String], off: u64, data: &[u8]) -> CoreResult<usize> {
        use std::io::{Seek, SeekFrom, Write};
        let p = self.locate(path)?;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).open(&p).map_err(map_io)?;
        f.seek(SeekFrom::Start(off)).map_err(map_io)?;
        f.write_all(data).map_err(map_io)?;
        Ok(data.len())
    }

    fn create(&mut self, path: &[String], dir: bool) -> CoreResult<()> {
        let p = self.path_of(path)?;
        if dir {
            std::fs::create_dir(&p).map_err(map_io)
        } else {
            std::fs::OpenOptions::new().write(true).create_new(true).open(&p).map(|_| ()).map_err(map_io)
        }
    }

    fn remove(&mut self, path: &[String], is_dir: bool) -> CoreResult<()> {
        let p = self.locate(path)?;
        if is_dir {
            std::fs::remove_dir(&p).map_err(map_io)
        } else {
            std::fs::remove_file(&p).map_err(map_io)
        }
    }

    fn rename(&mut self, from: &[String], to: &[String]) -> CoreResult<()> {
        let a = self.locate(from)?;
        let b = self.path_of(to)?;
        std::fs::rename(a, b).map_err(map_io)
    }

    fn read_link(&self, path: &[String]) -> CoreResult<String> {
        let p = self.locate(path)?;
        std::fs::read_link(&p).map(|t| t.to_string_lossy().into_owned()).map_err(map_io)
    }

    fn sync(&mut self, path: &[String]) -> CoreResult<()> {
        let p = self.locate(path)?;
        std::fs::File::open(&p).and_then(|f| f.sync_all()).map_err(map_io)
    }

    fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }
}
