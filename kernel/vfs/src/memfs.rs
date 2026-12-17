//! In-memory filesystem used by tests, by the early boot ramdisk, and as the fallback
//! root before a real volume is mounted.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use moos_abi::error::{CoreError, CoreResult};

use crate::fs::{DirEntry, Filesystem, Kind, Meta};

#[derive(Clone, Debug)]
enum Node {
    File(Vec<u8>),
    Dir(BTreeMap<String, Node>),
    Symlink(String),
    Device,
}

impl Node {
    fn kind(&self) -> Kind {
        match self {
            Node::File(_) => Kind::File,
            Node::Dir(_) => Kind::Directory,
            Node::Symlink(_) => Kind::Symlink,
            Node::Device => Kind::Device,
        }
    }

    fn size(&self) -> u64 {
        match self {
            Node::File(d) => d.len() as u64,
            Node::Symlink(t) => t.len() as u64,
            _ => 0,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct MemFs {
    root: BTreeMap<String, Node>,
    case_insensitive: bool,
}

impl MemFs {
    pub fn new() -> Self {
        Self::default()
    }

    /// NTFS/HFS-style volume: names fold case on lookup and creation.
    pub fn case_insensitive(mut self) -> Self {
        self.case_insensitive = true;
        self
    }

    fn dir(&self, path: &[String]) -> CoreResult<&BTreeMap<String, Node>> {
        let mut cur = &self.root;
        for comp in path {
            cur = match find(cur, comp, self.case_insensitive)? {
                Node::Dir(m) => m,
                _ => return Err(CoreError::NotDirectory),
            };
        }
        Ok(cur)
    }

    fn dir_mut(&mut self, path: &[String]) -> CoreResult<&mut BTreeMap<String, Node>> {
        let ci = self.case_insensitive;
        let mut cur = &mut self.root;
        for comp in path {
            let key = key_of(cur, comp, ci)?.ok_or(CoreError::PathNotFound)?;
            cur = match cur.get_mut(&key) {
                Some(Node::Dir(m)) => m,
                Some(_) => return Err(CoreError::NotDirectory),
                None => return Err(CoreError::PathNotFound),
            };
        }
        Ok(cur)
    }

    fn walk_to_parent<'s, 'p>(
        &'s mut self,
        path: &'p [String],
    ) -> CoreResult<(&'s mut BTreeMap<String, Node>, &'p str)> {
        let (last, parents) = path.split_last().ok_or(CoreError::NameInvalid)?;
        let dir = self.dir_mut(parents)?;
        Ok((dir, last.as_str()))
    }

    fn node(&self, path: &[String]) -> CoreResult<&Node> {
        let (last, parents) = path.split_last().ok_or(CoreError::NotFound)?;
        let dir = self.dir(parents)?;
        find(dir, last, self.case_insensitive)
    }

    fn node_mut(&mut self, path: &[String]) -> CoreResult<&mut Node> {
        let ci = self.case_insensitive;
        let (last, parents) = path.split_last().ok_or(CoreError::NotFound)?;
        let dir = self.dir_mut(parents)?;
        let key = key_of(dir, last, ci)?.ok_or(CoreError::NotFound)?;
        dir.get_mut(&key).ok_or(CoreError::NotFound)
    }

    // --- setup helpers -----------------------------------------------------------

    /// Creates a file with contents, creating parent directories as needed.
    pub fn write_file(&mut self, path: &str, data: &[u8]) -> CoreResult<()> {
        let comps = split(path);
        let (last, parents) = comps.split_last().ok_or(CoreError::NameInvalid)?;
        let dir = ensure_dir(&mut self.root, parents)?;
        dir.insert(last.clone(), Node::File(data.to_vec()));
        Ok(())
    }

    pub fn make_dir(&mut self, path: &str) -> CoreResult<()> {
        let comps = split(path);
        ensure_dir(&mut self.root, &comps)?;
        Ok(())
    }

    /// Adds a device node (the `NUL`/`CON`/`COM1` family, or a real device later).
    pub fn device(&mut self, path: &str) -> CoreResult<()> {
        let comps = split(path);
        let (last, parents) = comps.split_last().ok_or(CoreError::NameInvalid)?;
        let dir = ensure_dir(&mut self.root, parents)?;
        dir.insert(last.clone(), Node::Device);
        Ok(())
    }

    pub fn symlink(&mut self, path: &str, target: &str) -> CoreResult<()> {
        let comps = split(path);
        let (last, parents) = comps.split_last().ok_or(CoreError::NameInvalid)?;
        let dir = ensure_dir(&mut self.root, parents)?;
        dir.insert(last.clone(), Node::Symlink(target.to_string()));
        Ok(())
    }
}

/// Walks (creating as needed) the directory named by `comps`, relative to `dir`.
fn ensure_dir<'a>(
    dir: &'a mut BTreeMap<String, Node>,
    comps: &[String],
) -> CoreResult<&'a mut BTreeMap<String, Node>> {
    match comps.split_first() {
        None => Ok(dir),
        Some((first, rest)) => match dir.entry(first.clone()).or_insert_with(|| Node::Dir(BTreeMap::new())) {
            Node::Dir(m) => ensure_dir(m, rest),
            _ => Err(CoreError::NotDirectory),
        },
    }
}

fn split(path: &str) -> Vec<String> {
    path.split('/')
        .filter(|c| !c.is_empty())
        .map(|c| c.to_string())
        .collect()
}

fn key_of(dir: &BTreeMap<String, Node>, name: &str, ci: bool) -> CoreResult<Option<String>> {
    if dir.contains_key(name) {
        return Ok(Some(name.to_string()));
    }
    if ci {
        for k in dir.keys() {
            if k.eq_ignore_ascii_case(name) {
                return Ok(Some(k.clone()));
            }
        }
    }
    Ok(None)
}

fn find<'a>(dir: &'a BTreeMap<String, Node>, name: &str, ci: bool) -> CoreResult<&'a Node> {
    let key = key_of(dir, name, ci)?.ok_or(CoreError::NotFound)?;
    dir.get(&key).ok_or(CoreError::NotFound)
}

impl Filesystem for MemFs {
    fn lookup(&self, path: &[String]) -> CoreResult<Meta> {
        if path.is_empty() {
            return Ok(Meta::dir());
        }
        let node = self.node(path)?;
        Ok(Meta { kind: node.kind(), size: node.size(), readonly: false })
    }

    fn read_dir(&self, path: &[String]) -> CoreResult<Vec<DirEntry>> {
        let dir = self.dir(path)?;
        Ok(dir
            .iter()
            .map(|(name, node)| DirEntry { name: name.clone(), kind: node.kind(), size: node.size() })
            .collect())
    }

    fn read_at(&self, path: &[String], off: u64, buf: &mut [u8]) -> CoreResult<usize> {
        match self.node(path)? {
            Node::File(data) => {
                let start = (off as usize).min(data.len());
                let n = buf.len().min(data.len() - start);
                buf[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
            Node::Dir(_) => Err(CoreError::IsDirectory),
            _ => Err(CoreError::InvalidArgument),
        }
    }

    fn write_at(&mut self, path: &[String], off: u64, data: &[u8]) -> CoreResult<usize> {
        match self.node_mut(path)? {
            Node::File(bytes) => {
                let start = off as usize;
                if bytes.len() < start + data.len() {
                    bytes.resize(start + data.len(), 0);
                }
                bytes[start..start + data.len()].copy_from_slice(data);
                Ok(data.len())
            }
            Node::Dir(_) => Err(CoreError::IsDirectory),
            _ => Err(CoreError::InvalidArgument),
        }
    }

    fn create(&mut self, path: &[String], dir: bool) -> CoreResult<()> {
        let ci = self.case_insensitive;
        let (parent, name) = self.walk_to_parent(path)?;
        if key_of(parent, name, ci)?.is_some() {
            return Err(CoreError::NameCollision);
        }
        let node = if dir { Node::Dir(BTreeMap::new()) } else { Node::File(Vec::new()) };
        parent.insert(name.to_string(), node);
        Ok(())
    }

    fn remove(&mut self, path: &[String], is_dir: bool) -> CoreResult<()> {
        let ci = self.case_insensitive;
        let (parent, name) = self.walk_to_parent(path)?;
        let key = key_of(parent, name, ci)?.ok_or(CoreError::NotFound)?;
        match parent.get(&key) {
            Some(Node::Dir(m)) => {
                if !is_dir {
                    return Err(CoreError::IsDirectory);
                }
                if !m.is_empty() {
                    return Err(CoreError::NotEmpty);
                }
            }
            Some(_) if is_dir => return Err(CoreError::NotDirectory),
            Some(_) => {}
            None => return Err(CoreError::NotFound),
        }
        parent.remove(&key);
        Ok(())
    }

    fn rename(&mut self, from: &[String], to: &[String]) -> CoreResult<()> {
        let node = self.node(from)?.clone();
        self.remove(from, matches!(node, Node::Dir(_)))?;
        let (parent, name) = self.walk_to_parent(to)?;
        parent.insert(name.to_string(), node);
        Ok(())
    }

    fn read_link(&self, path: &[String]) -> CoreResult<String> {
        match self.node(path)? {
            Node::Symlink(t) => Ok(t.clone()),
            _ => Err(CoreError::InvalidArgument),
        }
    }

    fn sync(&mut self, _path: &[String]) -> CoreResult<()> {
        Ok(())
    }

    fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }
}
