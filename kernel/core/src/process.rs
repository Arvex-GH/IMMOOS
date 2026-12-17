//! Processes.
//!
//! A process is the unit of personality: it carries the ABI it was created under, its
//! own handle table, its working directory in system space, and the image it came
//! from. Two processes of different personalities are the same kind of object to the
//! kernel — which is why a single task manager can see all of them.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use moos_abi::error::{CoreError, CoreResult};
use moos_abi::personality::Personality;

use crate::handle::{HandleStyle, HandleTable};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ProcessState {
    Ready,
    Running,
    Exited,
}

#[derive(Clone, Debug)]
pub struct Process {
    pub id: u32,
    pub personality: Personality,
    pub name: String,
    /// System path of the executable, once it has one.
    pub image: Option<String>,
    pub entry: u64,
    /// Always a system path: the personality's spelling was resolved at creation.
    pub cwd: String,
    pub handles: HandleTable,
    pub threads: Vec<u32>,
    pub state: ProcessState,
    pub exit_code: Option<i32>,
}

impl Process {
    pub fn new(id: u32, personality: Personality, name: &str, cwd: &str) -> Self {
        Process {
            id,
            personality,
            name: name.to_string(),
            image: None,
            entry: 0,
            cwd: cwd.to_string(),
            handles: HandleTable::new(HandleStyle::from_personality(personality)),
            threads: Vec::new(),
            state: ProcessState::Ready,
            exit_code: None,
        }
    }

    pub fn is_alive(&self) -> bool {
        self.state != ProcessState::Exited
    }
}

#[derive(Debug)]
pub struct ProcessTable {
    procs: Vec<Process>,
    next_id: u32,
    current: Option<u32>,
}

impl Default for ProcessTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ProcessTable {
    pub fn new() -> Self {
        ProcessTable { procs: Vec::new(), next_id: 1, current: None }
    }

    pub fn create(&mut self, personality: Personality, name: &str, cwd: &str) -> u32 {
        let id = self.next_id;
        self.next_id += 1;
        self.procs.push(Process::new(id, personality, name, cwd));
        id
    }

    pub fn get(&self, pid: u32) -> CoreResult<&Process> {
        self.procs.iter().find(|p| p.id == pid).ok_or(CoreError::NotFound)
    }

    pub fn get_mut(&mut self, pid: u32) -> CoreResult<&mut Process> {
        self.procs.iter_mut().find(|p| p.id == pid).ok_or(CoreError::NotFound)
    }

    pub fn all(&self) -> &[Process] {
        &self.procs
    }

    pub fn current(&self) -> Option<&Process> {
        self.current.and_then(|pid| self.get(pid).ok())
    }

    pub fn current_id(&self) -> Option<u32> {
        self.current
    }

    pub fn set_current(&mut self, pid: u32) -> CoreResult<()> {
        self.get(pid)?;
        self.current = Some(pid);
        Ok(())
    }

    pub fn kill(&mut self, pid: u32, code: i32) -> CoreResult<()> {
        let p = self.get_mut(pid)?;
        p.state = ProcessState::Exited;
        p.exit_code = Some(code);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::handle::HandleStyle;

    #[test]
    fn personalities_get_their_own_handle_style() {
        let mut t = ProcessTable::new();
        let lx = t.create(Personality::Linux, "sh", "/");
        let nt = t.create(Personality::Windows, "cmd.exe", "/win/c");
        assert_eq!(t.get(lx).unwrap().handles.style(), HandleStyle::Posix);
        assert_eq!(t.get(nt).unwrap().handles.style(), HandleStyle::Nt);
        assert_ne!(lx, nt);
    }

    #[test]
    fn exit_is_recorded() {
        let mut t = ProcessTable::new();
        let p = t.create(Personality::Darwin, "ls", "/");
        t.kill(p, 0).unwrap();
        assert_eq!(t.get(p).unwrap().exit_code, Some(0));
        assert!(!t.get(p).unwrap().is_alive());
    }
}
