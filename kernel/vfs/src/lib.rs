//! The MOOS namespace.
//!
//! There is exactly one file tree in the system. A personality does not get its own
//! filesystem: it gets a *spelling* of this one, translated by [`path::parse`], and a
//! set of [`namespace::Mount`]s that decide which backend stores which subtree.
//!
//! ```text
//!   Linux   /etc/hosts
//!   Windows C:\Windows\System32\drivers\etc\hosts
//!   Darwin  /private/etc/hosts
//!        \        |        /
//!         \       |       /
//!          one namespace: /win/c/Windows/... , /etc/hosts , /media/...
//! ```
//!
//! Because every world's files live in the same tree, a single file browser (or a
//! single `ls`) can show the Windows volume, the Debian root, and mounted disks side
//! by side without crossing a boundary.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod fs;
pub mod memfs;
pub mod namespace;
pub mod path;

pub use fs::{DirEntry, Filesystem, Kind, Meta};
pub use namespace::{MountOpts, Resolved, Vfs};
pub use path::{join_system, parent_system};

#[cfg(test)]
extern crate std;
