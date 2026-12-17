//! Mount table and name resolution.
//!
//! Mounts are matched by longest prefix on component boundaries, case-folded when the
//! backend's volume is case-insensitive. Resolution walks one component at a time so a
//! symlink can be followed without re-parsing the whole path; expansion is capped at
//! 40 hops, which is the same budget Linux and Darwin use.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use moos_abi::error::{CoreError, CoreResult};
use moos_abi::personality::Personality;

use crate::fs::{DirEntry, Filesystem, Kind, Meta};
use crate::path;

#[derive(Clone, Debug, Default)]
pub struct MountOpts {
    /// Unset means "whatever the backend reports".
    pub case_insensitive: Option<bool>,
    pub read_only: bool,
    /// Human label shown by `moosctl ns` (e.g. `ntfs:windows`, `host:/`).
    pub label: String,
}

impl MountOpts {
    pub fn labelled(label: &str) -> Self {
        MountOpts { label: label.to_string(), ..Default::default() }
    }

    pub fn read_only(mut self) -> Self {
        self.read_only = true;
        self
    }

    pub fn case_insensitive(mut self, yes: bool) -> Self {
        self.case_insensitive = Some(yes);
        self
    }
}

pub struct Mount {
    prefix: String,
    comps: Vec<String>,
    fs: Box<dyn Filesystem>,
    opts: MountOpts,
    case_insensitive: bool,
}

impl Mount {
    pub fn prefix(&self) -> &str {
        &self.prefix
    }

    pub fn opts(&self) -> &MountOpts {
        &self.opts
    }

    pub fn case_insensitive(&self) -> bool {
        self.case_insensitive
    }

    pub fn filesystem(&self) -> &dyn Filesystem {
        self.fs.as_ref()
    }
}

#[derive(Clone, Debug)]
pub struct Resolved {
    pub mount: usize,
    /// Path relative to the mount point.
    pub path: Vec<String>,
    pub meta: Meta,
    /// A directory that exists only because something is mounted below it
    /// (`/win`, `/media` when empty). It has no backend and cannot be written.
    pub synthetic: bool,
}

pub struct Vfs {
    mounts: Vec<Mount>,
}

impl Default for Vfs {
    fn default() -> Self {
        Self::new()
    }
}

impl Vfs {
    pub fn new() -> Self {
        Vfs { mounts: Vec::new() }
    }

    pub fn mount(&mut self, prefix: &str, fs: Box<dyn Filesystem>, opts: MountOpts) {
        let comps: Vec<String> = prefix
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.to_string())
            .collect();
        let case_insensitive = opts.case_insensitive.unwrap_or_else(|| fs.case_insensitive());
        let prefix = if comps.is_empty() {
            "/".to_string()
        } else {
            alloc::format!("/{}", comps.join("/"))
        };
        self.mounts.push(Mount { prefix, comps, fs, opts, case_insensitive });
    }

    pub fn mounts(&self) -> &[Mount] {
        &self.mounts
    }

    /// Longest-prefix mount for an absolute system path, with the number of
    /// components the mount consumed.
    fn find_mount(&self, comps: &[String]) -> Option<(usize, usize)> {
        let mut best: Option<(usize, usize)> = None;
        for (i, m) in self.mounts.iter().enumerate() {
            if m.comps.len() > comps.len() {
                continue;
            }
            let ok = m.comps.iter().zip(comps.iter()).all(|(a, b)| {
                if m.case_insensitive {
                    a.eq_ignore_ascii_case(b)
                } else {
                    a == b
                }
            });
            if ok {
                let matched = m.comps.len();
                if best.is_none_or(|(_, len)| matched >= len) {
                    best = Some((i, matched));
                }
            }
        }
        best
    }

    fn mount_for<'a>(&'a self, comps: &[String]) -> CoreResult<(&'a Mount, Vec<String>)> {
        let (i, matched) = self.find_mount(comps).ok_or(CoreError::PathNotFound)?;
        Ok((&self.mounts[i], comps[matched..].to_vec()))
    }

    pub fn resolve(&self, system_path: &str) -> CoreResult<Resolved> {
        self.resolve_inner(system_path, true)
    }

    /// Resolves without following a symlink in the final position (`lstat`).
    pub fn resolve_no_follow(&self, system_path: &str) -> CoreResult<Resolved> {
        self.resolve_inner(system_path, false)
    }

    fn resolve_inner(&self, system_path: &str, follow_final: bool) -> CoreResult<Resolved> {
        let mut cur: Vec<String> = Vec::new();
        let mut pending: Vec<String> = system_path
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.to_string())
            .collect();
        let mut expansions = 0usize;

        while !pending.is_empty() {
            let comp = pending.remove(0);
            match comp.as_str() {
                "." => continue,
                ".." => {
                    cur.pop();
                    continue;
                }
                _ => {}
            }

            let mut candidate = cur.clone();
            candidate.push(comp.clone());
            let (mount, rel) = self.mount_for(&candidate)?;
            // A mount point is a directory even when no backend stores it: `/win`
            // exists only because `/win/c` is mounted.
            let synthetic = rel.is_empty() || self.has_mount_under(&candidate);
            let meta = if synthetic { crate::fs::Meta::dir() } else { mount.fs.lookup(&rel)? };

            if meta.kind == Kind::Symlink && (follow_final || !pending.is_empty()) {
                let target = mount.fs.read_link(&rel)?;
                expansions += 1;
                if expansions > 40 {
                    return Err(CoreError::Loop);
                }
                let absolute = target.starts_with('/');
                let mut next: Vec<String> = target
                    .split('/')
                    .filter(|c| !c.is_empty())
                    .map(|c| c.to_string())
                    .collect();
                next.extend(pending);
                if absolute {
                    cur.clear();
                }
                pending = next;
                continue;
            }

            cur = candidate;
            if pending.is_empty() {
                let (mount, rel) = self.mount_for(&cur)?;
                let synthetic = self.has_mount_under(&cur);
                let meta = if synthetic { crate::fs::Meta::dir() } else { mount.fs.lookup(&rel)? };
                return Ok(Resolved {
                    mount: self.index_of(mount),
                    path: if synthetic { Vec::new() } else { rel },
                    meta,
                    synthetic,
                });
            }
        }

        // The root itself.
        let (mount, rel) = self.mount_for(&cur)?;
        let meta = mount.fs.lookup(&rel)?;
        Ok(Resolved { mount: self.index_of(mount), path: rel, meta, synthetic: false })
    }

    fn index_of(&self, mount: &Mount) -> usize {
        self.mounts
            .iter()
            .position(|m| core::ptr::eq(m, mount))
            .unwrap_or(0)
    }

    // --- operations --------------------------------------------------------------

    pub fn stat(&self, system_path: &str) -> CoreResult<Meta> {
        Ok(self.resolve(system_path)?.meta)
    }

    pub fn read_dir(&self, system_path: &str) -> CoreResult<Vec<DirEntry>> {
        let comps: Vec<String> = system_path
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.to_string())
            .collect();
        let mut entries = match self.resolve(system_path) {
            Ok(r) => {
                if !r.meta.kind.is_dir() {
                    return Err(CoreError::NotDirectory);
                }
                if r.synthetic {
                    alloc::vec::Vec::new()
                } else {
                    self.mounts[r.mount].fs.read_dir(&r.path)?
                }
            }
            // Directories that exist only as mount parents.
            Err(CoreError::NotFound) if self.has_mount_under(&comps) => alloc::vec::Vec::new(),
            Err(e) => return Err(e),
        };
        for name in self.mount_children(&comps) {
            if !entries.iter().any(|e| e.name.eq_ignore_ascii_case(&name)) {
                entries.push(DirEntry { name, kind: Kind::Directory, size: 0 });
            }
        }
        entries.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase()));
        Ok(entries)
    }

    /// Names of mounts that hang directly off the directory `comps`.
    fn mount_children(&self, comps: &[String]) -> Vec<String> {
        let mut out = Vec::new();
        for m in &self.mounts {
            if m.comps.len() != comps.len() + 1 {
                continue;
            }
            let ok = m
                .comps
                .iter()
                .zip(comps.iter())
                .all(|(a, b)| if m.case_insensitive { a.eq_ignore_ascii_case(b) } else { a == b });
            if ok {
                let name = m.comps[comps.len()].clone();
                if !out.contains(&name) {
                    out.push(name);
                }
            }
        }
        out
    }

    fn has_mount_under(&self, comps: &[String]) -> bool {
        self.mounts.iter().any(|m| {
            m.comps.len() > comps.len()
                && m.comps.iter().zip(comps.iter()).all(|(a, b)| {
                    if m.case_insensitive { a.eq_ignore_ascii_case(b) } else { a == b }
                })
        })
    }

    pub fn read_at(&self, system_path: &str, off: u64, buf: &mut [u8]) -> CoreResult<usize> {
        let r = self.resolve(system_path)?;
        if r.synthetic {
            return Err(CoreError::IsDirectory);
        }
        let m = &self.mounts[r.mount];
        m.fs.read_at(&r.path, off, buf)
    }

    pub fn read_to_end(&self, system_path: &str) -> CoreResult<Vec<u8>> {
        let r = self.resolve(system_path)?;
        if r.synthetic {
            return Err(CoreError::IsDirectory);
        }
        let m = &self.mounts[r.mount];
        crate::fs::read_to_end(m.fs.as_ref(), &r.path)
    }

    pub fn write_at(&mut self, system_path: &str, off: u64, data: &[u8]) -> CoreResult<usize> {
        let r = self.resolve(system_path)?;
        if r.synthetic {
            return Err(CoreError::IsDirectory);
        }
        let m = &mut self.mounts[r.mount];
        if m.opts.read_only {
            return Err(CoreError::ReadOnly);
        }
        m.fs.write_at(&r.path, off, data)
    }

    pub fn create(&mut self, system_path: &str, dir: bool) -> CoreResult<()> {
        let (mount_index, rel) = self.resolve_target(system_path)?;
        if self.mounts[mount_index].opts.read_only {
            return Err(CoreError::ReadOnly);
        }
        self.mounts[mount_index].fs.create(&rel, dir)
    }

    /// Resolves the *parent* of `system_path` and appends the final component, so a
    /// not-yet-existing name can be created or renamed onto. Symlinks in the parent
    /// are followed; the final component is not.
    fn resolve_target(&self, system_path: &str) -> CoreResult<(usize, Vec<String>)> {
        let comps: Vec<String> = system_path
            .split('/')
            .filter(|c| !c.is_empty())
            .map(|c| c.to_string())
            .collect();
        let (last, parents) = comps.split_last().ok_or(CoreError::NameInvalid)?;
        let parent_path = if parents.is_empty() {
            "/".to_string()
        } else {
            alloc::format!("/{}", parents.join("/"))
        };
        let parent = self.resolve(&parent_path)?;
        if !parent.meta.kind.is_dir() {
            return Err(CoreError::NotDirectory);
        }
        if parent.synthetic {
            return Err(CoreError::AccessDenied);
        }
        let mut rel = parent.path;
        rel.push(last.clone());
        Ok((parent.mount, rel))
    }

    pub fn remove(&mut self, system_path: &str, is_dir: bool) -> CoreResult<()> {
        let r = self.resolve_no_follow(system_path)?;
        if self.mounts[r.mount].opts.read_only {
            return Err(CoreError::ReadOnly);
        }
        self.mounts[r.mount].fs.remove(&r.path, is_dir)
    }

    pub fn rename(&mut self, from: &str, to: &str) -> CoreResult<()> {
        let a = self.resolve_no_follow(from)?;
        if a.synthetic {
            return Err(CoreError::NotFound);
        }
        let (to_mount, to_rel) = self.resolve_target(to)?;
        if a.mount != to_mount {
            return Err(CoreError::CrossDevice);
        }
        if self.mounts[a.mount].opts.read_only {
            return Err(CoreError::ReadOnly);
        }
        self.mounts[a.mount].fs.rename(&a.path, &to_rel)
    }

    pub fn read_link(&self, system_path: &str) -> CoreResult<String> {
        let r = self.resolve_no_follow(system_path)?;
        self.mounts[r.mount].fs.read_link(&r.path)
    }

    pub fn sync(&mut self, system_path: &str) -> CoreResult<()> {
        let r = self.resolve(system_path)?;
        self.mounts[r.mount].fs.sync(&r.path)
    }

    /// Resolves what a program in `personality` would call `raw`, starting from
    /// `cwd` (a system path).
    pub fn lookup(
        &self,
        personality: Personality,
        raw: &str,
        cwd: &str,
    ) -> CoreResult<(String, Resolved)> {
        let system = path::parse(personality, raw, cwd)?;
        let resolved = self.resolve(&system)?;
        Ok((system, resolved))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::memfs::MemFs;

    fn fixture() -> Vfs {
        let mut vfs = Vfs::new();
        let mut root = MemFs::new();
        root.write_file("/etc/hostname", b"moos\n").unwrap();
        root.write_file("/usr/lib/libc.so.6", b"\x7fELF").unwrap();
        root.make_dir("/Users/me").unwrap();
        root.write_file("/Users/me/notes.txt", b"hello").unwrap();
        root.symlink("/etc/hosts", "/etc/hostname").unwrap();
        root.symlink("/loop/a", "/loop/b").unwrap();
        root.symlink("/loop/b", "/loop/a").unwrap();
        vfs.mount("/", Box::new(root), MountOpts::labelled("ramfs:root"));

        let mut win = MemFs::new().case_insensitive();
        win.write_file("/Windows/System32/cmd.exe", b"MZ").unwrap();
        win.write_file("/Users/Me/AppData/Local/state.db", b"db").unwrap();
        vfs.mount("/win/c", Box::new(win), MountOpts::labelled("ntfs:c").case_insensitive(true));

        vfs
    }

    #[test]
    fn mounts_are_matched_by_longest_prefix() {
        let vfs = fixture();
        assert_eq!(vfs.mounts().len(), 2);
        let r = vfs.resolve("/win/c/Windows/System32/cmd.exe").unwrap();
        assert_eq!(r.mount, 1);
        assert_eq!(r.path, alloc::vec!["Windows", "System32", "cmd.exe"]);
        let r = vfs.resolve("/etc/hostname").unwrap();
        assert_eq!(r.mount, 0);
    }

    #[test]
    fn case_folding_only_where_the_volume_folds() {
        let vfs = fixture();
        assert!(vfs.resolve("/win/c/windows/system32/CMD.EXE").is_ok());
        assert!(vfs.resolve("/ETC/hostname").is_err());
    }

    #[test]
    fn symlinks_resolve_and_loops_are_caught() {
        let vfs = fixture();
        let data = vfs.read_to_end("/etc/hosts").unwrap();
        assert_eq!(data, b"moos\n");
        assert_eq!(vfs.stat("/etc/hosts").unwrap().kind, Kind::File);
        assert_eq!(vfs.resolve_no_follow("/etc/hosts").unwrap().meta.kind, Kind::Symlink);
        assert_eq!(vfs.read_to_end("/loop/a"), Err(CoreError::Loop));
    }

    #[test]
    fn relative_symlink_targets() {
        let mut vfs = Vfs::new();
        let mut fs = MemFs::new();
        fs.make_dir("/usr/bin").unwrap();
        fs.write_file("/usr/bin/tool", b"x").unwrap();
        fs.symlink("/usr/bin/shortcut", "tool").unwrap();
        vfs.mount("/", Box::new(fs), MountOpts::default());
        assert_eq!(vfs.read_to_end("/usr/bin/shortcut").unwrap(), b"x");
    }

    #[test]
    fn personality_views_reach_the_same_bytes() {
        let vfs = fixture();
        // Three spellings, three worlds, same namespace machinery.
        let (sys, r) = vfs
            .lookup(Personality::Linux, "/Users/me/notes.txt", "/")
            .unwrap();
        assert_eq!(sys, "/Users/me/notes.txt");
        assert!(r.meta.kind == Kind::File);

        let (sys, _) = vfs
            .lookup(Personality::Windows, r"C:\Windows\System32\cmd.exe", "/win/c")
            .unwrap();
        assert_eq!(sys, "/win/c/Windows/System32/cmd.exe");

        let (sys, _) = vfs.lookup(Personality::Darwin, "/private/etc/hostname", "/").unwrap();
        assert_eq!(sys, "/etc/hostname");
    }

    #[test]
    fn read_only_mounts_refuse_writes() {
        let mut root = MemFs::new();
        root.write_file("/f", b"x").unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(root), MountOpts::labelled("ro").read_only());
        assert_eq!(vfs.write_at("/f", 0, b"y"), Err(CoreError::ReadOnly));
        assert_eq!(vfs.create("/g", false), Err(CoreError::ReadOnly));
    }

    #[test]
    fn create_remove_rename() {
        let mut root = MemFs::new();
        root.make_dir("/tmp").unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(root), MountOpts::default());
        vfs.create("/tmp/a", false).unwrap();
        vfs.write_at("/tmp/a", 0, b"hello world").unwrap();
        assert_eq!(vfs.read_to_end("/tmp/a").unwrap(), b"hello world");
        vfs.rename("/tmp/a", "/tmp/b").unwrap();
        assert!(vfs.stat("/tmp/a").is_err());
        assert_eq!(vfs.read_to_end("/tmp/b").unwrap(), b"hello world");
        assert_eq!(vfs.remove("/tmp", true), Err(CoreError::NotEmpty));
        vfs.remove("/tmp/b", false).unwrap();
        vfs.remove("/tmp", true).unwrap();
        assert!(vfs.stat("/tmp").is_err());
    }

    #[test]
    fn directory_listing_is_sorted() {
        let mut root = MemFs::new();
        root.write_file("/d/zeta", b"").unwrap();
        root.write_file("/d/alpha", b"").unwrap();
        root.write_file("/d/Beta", b"").unwrap();
        let mut vfs = Vfs::new();
        vfs.mount("/", Box::new(root), MountOpts::default());
        let names: Vec<String> = vfs.read_dir("/d").unwrap().into_iter().map(|e| e.name).collect();
        assert_eq!(names, alloc::vec!["alpha", "Beta", "zeta"]);
    }
}
