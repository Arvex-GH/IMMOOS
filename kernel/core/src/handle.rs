//! Handle tables.
//!
//! A handle is a personality-visible number that names a kernel object. The two
//! conventions in the wild are incompatible, so the core stores one table per process
//! and two encodings:
//!
//! * POSIX — small dense integers, `0..2` already taken by stdio.
//! * NT — integers that are a multiple of 4, never `0`, allocated monotonically.
//!
//! Staleness is caught in the core object store (see [`crate::object`]): a handle to a
//! destroyed object resolves but reports [`CoreError::StaleHandle`], which each
//! personality turns into its own idiom (`EBADF`, `STATUS_INVALID_HANDLE`).

use alloc::vec::Vec;

use moos_abi::error::{CoreError, CoreResult};

use crate::object::ObjRef;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HandleStyle {
    /// Linux/Darwin style.
    Posix,
    /// Windows style.
    Nt,
}

impl HandleStyle {
    pub const fn from_personality(p: moos_abi::Personality) -> HandleStyle {
        match p {
            moos_abi::Personality::Windows => HandleStyle::Nt,
            _ => HandleStyle::Posix,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct HandleEntry {
    pub object: ObjRef,
    /// Personality-neutral access mask; the personality decides what it means.
    pub access: u32,
}

#[derive(Clone, Debug)]
pub struct HandleTable {
    slots: Vec<Option<HandleEntry>>,
    style: HandleStyle,
    /// NT never reuses a value in this implementation: monotonic and therefore
    /// immune to the stale-handle reuse race the real kernel has to defend against.
    next: u64,
}

impl HandleTable {
    pub fn new(style: HandleStyle) -> Self {
        // POSIX reserves 0, 1, 2 for stdio.
        let first = if style == HandleStyle::Posix { 3 } else { 1 };
        HandleTable { slots: alloc::vec![None; first], style, next: 1 }
    }

    pub fn style(&self) -> HandleStyle {
        self.style
    }

    fn index(&self, value: u64) -> CoreResult<usize> {
        match self.style {
            HandleStyle::Posix => {
                let idx = value as usize;
                if idx < self.slots.len() { Ok(idx) } else { Err(CoreError::InvalidHandle) }
            }
            HandleStyle::Nt => {
                if value == 0 || value & 3 != 0 {
                    return Err(CoreError::InvalidHandle);
                }
                // Values are index-free in the NT encoding, so search.
                for (i, slot) in self.slots.iter().enumerate() {
                    if slot.is_some() && (i as u64 + 1) * 4 == value {
                        return Ok(i);
                    }
                }
                Err(CoreError::InvalidHandle)
            }
        }
    }

    /// Installs an object and returns the handle value the personality will see.
    ///
    /// POSIX reuses the lowest free number (that is what `dup2`-style code expects).
    /// NT allocates monotonically, so a closed handle value never comes back.
    pub fn install(&mut self, object: ObjRef, access: u32) -> u64 {
        let entry = HandleEntry { object, access };
        let value = match self.style {
            HandleStyle::Posix => {
                let mut free = None;
                for (i, slot) in self.slots.iter().enumerate() {
                    if slot.is_none() && i >= 3 {
                        free = Some(i);
                        break;
                    }
                }
                let idx = match free {
                    Some(i) => i,
                    None => {
                        self.slots.push(None);
                        self.slots.len() - 1
                    }
                };
                self.slots[idx] = Some(entry);
                idx as u64
            }
            HandleStyle::Nt => {
                let value = self.next * 4;
                self.next += 1;
                let idx = (value / 4 - 1) as usize;
                if idx >= self.slots.len() {
                    self.slots.resize(idx + 1, None);
                }
                self.slots[idx] = Some(entry);
                value
            }
        };
        value
    }

    /// Installs at an explicit value (used to hand a child its stdio).
    pub fn install_at(&mut self, value: u64, object: ObjRef, access: u32) -> CoreResult<()> {
        match self.style {
            HandleStyle::Posix => {
                let idx = value as usize;
                if idx >= self.slots.len() {
                    self.slots.resize(idx + 1, None);
                }
                self.slots[idx] = Some(HandleEntry { object, access });
                Ok(())
            }
            HandleStyle::Nt => {
                if value == 0 || value & 3 != 0 {
                    return Err(CoreError::InvalidArgument);
                }
                let idx = (value / 4).saturating_sub(1) as usize;
                if idx >= self.slots.len() {
                    self.slots.resize(idx + 1, None);
                }
                self.slots[idx] = Some(HandleEntry { object, access });
                Ok(())
            }
        }
    }

    pub fn get(&self, value: u64) -> CoreResult<HandleEntry> {
        let idx = self.index(value)?;
        self.slots.get(idx).and_then(|s| *s).ok_or(CoreError::InvalidHandle)
    }

    pub fn remove(&mut self, value: u64) -> CoreResult<HandleEntry> {
        let idx = self.index(value)?;
        self.slots
            .get_mut(idx)
            .and_then(|s| s.take())
            .ok_or(CoreError::InvalidHandle)
    }

    pub fn values(&self) -> Vec<u64> {
        let mut out = Vec::new();
        for (i, slot) in self.slots.iter().enumerate() {
            if slot.is_some() {
                out.push(match self.style {
                    HandleStyle::Posix => i as u64,
                    HandleStyle::Nt => (i as u64 + 1) * 4,
                });
            }
        }
        out
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(id: u32) -> ObjRef {
        ObjRef { id, generation: 1 }
    }

    #[test]
    fn posix_handles_start_at_three_and_reuse() {
        let mut t = HandleTable::new(HandleStyle::Posix);
        assert_eq!(t.install(obj(1), 0), 3);
        assert_eq!(t.install(obj(2), 0), 4);
        assert_eq!(t.install(obj(3), 0), 5);
        assert!(t.remove(4).is_ok());
        assert_eq!(t.install(obj(4), 0), 4, "lowest free slot is reused");
        assert_eq!(t.values(), alloc::vec![3, 4, 5]);
    }

    #[test]
    fn nt_handles_are_multiples_of_four_and_monotonic() {
        let mut t = HandleTable::new(HandleStyle::Nt);
        let a = t.install(obj(1), 0);
        let b = t.install(obj(2), 0);
        assert_eq!(a % 4, 0);
        assert_eq!(b % 4, 0);
        assert!(a > 0 && b > a);
        t.remove(a).unwrap();
        let c = t.install(obj(3), 0);
        assert!(c > b, "NT handles never go backwards");
        assert_eq!(t.get(0).unwrap_err(), CoreError::InvalidHandle);
        assert_eq!(t.get(3).unwrap_err(), CoreError::InvalidHandle);
    }

    #[test]
    fn invalid_and_double_close() {
        let mut t = HandleTable::new(HandleStyle::Posix);
        assert_eq!(t.get(3).unwrap_err(), CoreError::InvalidHandle);
        let h = t.install(obj(1), 0);
        assert_eq!(t.get(h).unwrap().object.id, 1);
        assert_eq!(t.remove(h).unwrap().object.id, 1);
        assert_eq!(t.remove(h).unwrap_err(), CoreError::InvalidHandle);
    }
}
