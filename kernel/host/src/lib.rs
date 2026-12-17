//! Host backend: the real core, running as an ordinary Linux process.
//!
//! The point is not to emulate anything. It is to have the actual namespace, the actual
//! object store, and the actual personality translators available for testing and
//! inspection while the bare-metal half of the kernel is still being written.

pub mod hostfs;
pub mod session;

pub use hostfs::HostFs;
pub use session::Session;

#[cfg(test)]
mod tests;
