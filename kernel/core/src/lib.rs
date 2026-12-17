//! The MOOS kernel core.
//!
//! One object store, one namespace, one scheduler, one clock. Personalities translate
//! into it; nothing above it knows where the application came from.
//!
//! Layering, from the bottom:
//!
//! ```text
//!   arch        registers, page tables, traps            (not yet written; M1)
//!   core        objects, handles, processes, scheduling   <- this crate
//!   vfs         one namespace, three path dialects
//!   image       ELF / PE / Mach-O parsing
//!   loader      placement, relocation, start-up records
//!   personality Linux | Windows | Darwin translation      (moos-personality)
//! ```
//!
//! The core is `no_std` and allocation-only, so it links into both the kernel image and
//! host tools without a second implementation.

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod dispatch;
pub mod handle;
pub mod kernel;
pub mod object;
pub mod process;
pub mod sched;

pub use dispatch::{CallCtx, Syscalls};
pub use handle::{HandleStyle, HandleTable};
pub use kernel::{Kernel, ObjectStore, Stats};
pub use object::{ObjRef, Object, OpenFlags};
pub use process::{Process, ProcessState, ProcessTable};
pub use sched::{Scheduler, Thread, ThreadState};

#[cfg(test)]
extern crate std;
