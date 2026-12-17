//! The one syscall surface shared by every personality.
//!
//! A `CoreCall` is a *mechanism*, deliberately free of POSIX or Win32 meaning:
//! `Open` is not `open(2)` and not `NtCreateFile` — both personalities lower onto it
//! and keep their own semantics (creation disposition, sharing modes, path syntax)
//! on their side of the line.

use core::fmt;

#[repr(u16)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub enum CoreCall {
    Nop = 0,

    // --- name resolution and I/O ------------------------------------------------
    Open = 1,
    Close = 2,
    Read = 3,
    Write = 4,
    Seek = 5,
    Stat = 6,
    ReadDir = 7,
    CreateDir = 8,
    RemoveDir = 9,
    Unlink = 10,
    Rename = 11,
    ReadLink = 12,
    Sync = 13,
    Truncate = 14,

    // --- memory -----------------------------------------------------------------
    Map = 20,
    Unmap = 21,
    Protect = 22,
    Lock = 23,

    // --- execution --------------------------------------------------------------
    ProcessCreate = 30,
    ProcessExit = 31,
    ProcessWait = 32,
    ThreadCreate = 33,
    ThreadExit = 34,
    ThreadYield = 35,
    HandleDuplicate = 36,
    HandleQuery = 37,

    // --- synchronisation and time ----------------------------------------------
    WaitAny = 40,
    EventCreate = 41,
    EventSignal = 42,
    TimerSet = 43,
    ClockGet = 44,
    RandomBytes = 45,

    // --- introspection ----------------------------------------------------------
    SystemInfo = 50,
    ObjectInfo = 51,
    DebugPrint = 52,
}

impl CoreCall {
    pub const fn from_u16(nr: u16) -> Option<CoreCall> {
        use CoreCall::*;
        Some(match nr {
            0 => Nop,
            1 => Open,
            2 => Close,
            3 => Read,
            4 => Write,
            5 => Seek,
            6 => Stat,
            7 => ReadDir,
            8 => CreateDir,
            9 => RemoveDir,
            10 => Unlink,
            11 => Rename,
            12 => ReadLink,
            13 => Sync,
            14 => Truncate,
            20 => Map,
            21 => Unmap,
            22 => Protect,
            23 => Lock,
            30 => ProcessCreate,
            31 => ProcessExit,
            32 => ProcessWait,
            33 => ThreadCreate,
            34 => ThreadExit,
            35 => ThreadYield,
            36 => HandleDuplicate,
            37 => HandleQuery,
            40 => WaitAny,
            41 => EventCreate,
            42 => EventSignal,
            43 => TimerSet,
            44 => ClockGet,
            45 => RandomBytes,
            50 => SystemInfo,
            51 => ObjectInfo,
            52 => DebugPrint,
            _ => return None,
        })
    }

    pub const fn name(self) -> &'static str {
        use CoreCall::*;
        match self {
            Nop => "nop",
            Open => "open",
            Close => "close",
            Read => "read",
            Write => "write",
            Seek => "seek",
            Stat => "stat",
            ReadDir => "readdir",
            CreateDir => "mkdir",
            RemoveDir => "rmdir",
            Unlink => "unlink",
            Rename => "rename",
            ReadLink => "readlink",
            Sync => "sync",
            Truncate => "truncate",
            Map => "map",
            Unmap => "unmap",
            Protect => "protect",
            Lock => "lock",
            ProcessCreate => "process_create",
            ProcessExit => "process_exit",
            ProcessWait => "process_wait",
            ThreadCreate => "thread_create",
            ThreadExit => "thread_exit",
            ThreadYield => "thread_yield",
            HandleDuplicate => "handle_dup",
            HandleQuery => "handle_query",
            WaitAny => "wait_any",
            EventCreate => "event_create",
            EventSignal => "event_signal",
            TimerSet => "timer_set",
            ClockGet => "clock_get",
            RandomBytes => "random",
            SystemInfo => "system_info",
            ObjectInfo => "object_info",
            DebugPrint => "debug_print",
        }
    }
}

impl fmt::Display for CoreCall {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// A syscall exactly as it arrived on the trap frame: number plus six raw
/// argument words. Personalities fill this in from their own registers.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct CallFrame {
    pub nr: u64,
    pub args: [u64; 6],
}

impl CallFrame {
    pub const fn new(nr: u64, args: [u64; 6]) -> Self {
        Self { nr, args }
    }

    pub fn arg(&self, i: usize) -> u64 {
        self.args.get(i).copied().unwrap_or(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbering_is_stable_and_round_trips() {
        for n in 0u16..=52 {
            if let Some(c) = CoreCall::from_u16(n) {
                assert_eq!(c as u16, n);
                assert_ne!(c.name(), "");
            }
        }
        assert!(CoreCall::from_u16(15).is_none());
    }
}
