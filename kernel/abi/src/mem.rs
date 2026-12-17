//! User memory access.
//!
//! Personalities decode their arguments out of the caller's address space. They do it
//! through this trait instead of raw pointers, which means every personality is
//! unit-testable on the host with a flat byte buffer and no `unsafe` anywhere.

use alloc::vec::Vec;

use crate::error::{CoreError, CoreResult};

pub trait Memory {
    fn read(&self, addr: u64, out: &mut [u8]) -> CoreResult<()>;
    fn write(&mut self, addr: u64, src: &[u8]) -> CoreResult<()>;
    /// Reads a NUL-terminated byte string, faulting if it exceeds `max` bytes.
    fn read_cstr(&self, addr: u64, max: usize) -> CoreResult<Vec<u8>> {
        let mut out = Vec::new();
        let mut one = [0u8; 1];
        for i in 0..max {
            self.read(addr + i as u64, &mut one)?;
            if one[0] == 0 {
                return Ok(out);
            }
            out.push(one[0]);
        }
        Err(CoreError::NameTooLong)
    }

    // Little-endian scalar helpers; every personality MOOS supports is LE.
    fn read_u16(&self, addr: u64) -> CoreResult<u16> {
        let mut b = [0u8; 2];
        self.read(addr, &mut b)?;
        Ok(u16::from_le_bytes(b))
    }
    fn read_u32(&self, addr: u64) -> CoreResult<u32> {
        let mut b = [0u8; 4];
        self.read(addr, &mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn read_u64(&self, addr: u64) -> CoreResult<u64> {
        let mut b = [0u8; 8];
        self.read(addr, &mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn write_u32(&mut self, addr: u64, v: u32) -> CoreResult<()> {
        self.write(addr, &v.to_le_bytes())
    }
    fn write_u64(&mut self, addr: u64, v: u64) -> CoreResult<()> {
        self.write(addr, &v.to_le_bytes())
    }
    /// Reads `count` consecutive NUL-terminated strings (argv/envp vectors).
    fn read_string_vector(&self, addr: u64, count: usize, max_len: usize) -> CoreResult<Vec<Vec<u8>>> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let p = self.read_u64(addr + 8 * i as u64)?;
            if p == 0 {
                break;
            }
            out.push(self.read_cstr(p, max_len)?);
        }
        Ok(out)
    }
}

/// A flat, host-testable address space window.
///
/// Not the real thing (the real one is the process's page table), but it implements
/// the same contract, so personality code exercised against `FlatMemory` is the code
/// that runs against a live address space.
#[derive(Clone, Debug, Default)]
pub struct FlatMemory {
    pub base: u64,
    pub bytes: Vec<u8>,
}

impl FlatMemory {
    pub fn new(base: u64, size: usize) -> Self {
        Self { base, bytes: alloc::vec![0u8; size] }
    }

    pub fn from_slice(base: u64, data: &[u8]) -> Self {
        Self { base, bytes: data.to_vec() }
    }

    /// Convenience for tests: writes a string plus its NUL, returns its address.
    pub fn push_cstr(&mut self, s: &str) -> u64 {
        let addr = self.base + self.bytes.len() as u64;
        self.bytes.extend_from_slice(s.as_bytes());
        self.bytes.push(0);
        addr
    }

    fn range(&self, addr: u64, len: usize) -> CoreResult<usize> {
        let off = addr
            .checked_sub(self.base)
            .ok_or(CoreError::Fault)? as usize;
        if off.checked_add(len).is_none_or(|end| end > self.bytes.len()) {
            return Err(CoreError::Fault);
        }
        Ok(off)
    }
}

impl Memory for FlatMemory {
    fn read(&self, addr: u64, out: &mut [u8]) -> CoreResult<()> {
        let off = self.range(addr, out.len())?;
        out.copy_from_slice(&self.bytes[off..off + out.len()]);
        Ok(())
    }

    fn write(&mut self, addr: u64, src: &[u8]) -> CoreResult<()> {
        let off = self.range(addr, src.len())?;
        self.bytes[off..off + src.len()].copy_from_slice(src);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cstr_and_faults() {
        let mut m = FlatMemory::new(0x1000, 16);
        let p = m.push_cstr("hello");
        assert_eq!(m.read_cstr(p, 64).unwrap(), b"hello");
        assert_eq!(m.read_cstr(p, 3), Err(CoreError::NameTooLong));
        assert_eq!(m.read_cstr(0x10, 8), Err(CoreError::Fault));
    }

    #[test]
    fn string_vector() {
        let mut m = FlatMemory::new(0x1000, 4096);
        let a = m.push_cstr("alpha");
        let b = m.push_cstr("beta");
        let vector = 0x1000;
        m.write_u64(vector, a).unwrap();
        m.write_u64(vector + 8, b).unwrap();
        m.write_u64(vector + 16, 0).unwrap();
        let argv = m.read_string_vector(vector, 8, 64).unwrap();
        assert_eq!(argv, alloc::vec![b"alpha".to_vec(), b"beta".to_vec()]);
    }
}
