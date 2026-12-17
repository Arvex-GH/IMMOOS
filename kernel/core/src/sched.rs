//! Scheduler skeleton.
//!
//! Round-robin with priorities over a per-CPU run queue. It exists now so that the
//! syscall surface (`ThreadYield`, `ThreadCreate`, blocking waits) has somewhere real
//! to land, and so the personality layers can be written against a stable shape
//! before there is a timer interrupt to drive it.

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ThreadState {
    Ready,
    Running,
    Blocked,
    Exited,
}

#[derive(Clone, Debug)]
pub struct Thread {
    pub tid: u32,
    pub pid: u32,
    pub name: String,
    pub state: ThreadState,
    /// Lower runs first. 0 is real-time-ish, 31 is idle; same direction as NT's IRQL-free
    /// notion of priority.
    pub priority: u8,
    pub ticks: u64,
}

#[derive(Debug, Default)]
pub struct Scheduler {
    threads: Vec<Thread>,
    runq: VecDeque<u32>,
    next_tid: u32,
    current: Option<u32>,
}

impl Scheduler {
    pub fn new() -> Self {
        Scheduler { threads: Vec::new(), runq: VecDeque::new(), next_tid: 1, current: None }
    }

    pub fn spawn(&mut self, pid: u32, name: &str, priority: u8) -> u32 {
        let tid = self.next_tid;
        self.next_tid += 1;
        self.threads.push(Thread {
            tid,
            pid,
            name: name.into(),
            state: ThreadState::Ready,
            priority,
            ticks: 0,
        });
        self.runq.push_back(tid);
        tid
    }

    pub fn thread(&self, tid: u32) -> Option<&Thread> {
        self.threads.iter().find(|t| t.tid == tid)
    }

    pub fn thread_mut(&mut self, tid: u32) -> Option<&mut Thread> {
        self.threads.iter_mut().find(|t| t.tid == tid)
    }

    pub fn threads(&self) -> &[Thread] {
        &self.threads
    }

    pub fn current(&self) -> Option<u32> {
        self.current
    }

    /// Picks the next runnable thread. Highest priority wins; ties are round-robin.
    pub fn pick(&mut self) -> Option<u32> {
        if self.runq.is_empty() {
            self.current = None;
            return None;
        }
        let mut best: Option<(usize, u8)> = None;
        for (i, tid) in self.runq.iter().enumerate() {
            let p = self.thread(*tid).map(|t| t.priority).unwrap_or(31);
            if best.is_none_or(|(_, bp)| p < bp) {
                best = Some((i, p));
            }
        }
        let (idx, _) = best?;
        let tid = self.runq.remove(idx)?;
        if let Some(t) = self.thread_mut(tid) {
            t.state = ThreadState::Running;
            t.ticks += 1;
        }
        self.current = Some(tid);
        Some(tid)
    }

    /// Round-robin handoff: the running thread goes to the back of the queue.
    pub fn yield_current(&mut self) {
        if let Some(tid) = self.current {
            if let Some(t) = self.thread_mut(tid) {
                if t.state == ThreadState::Running {
                    t.state = ThreadState::Ready;
                }
            }
            if self.thread(tid).map(|t| t.state) == Some(ThreadState::Ready) {
                self.runq.push_back(tid);
            }
        }
        self.current = None;
    }

    pub fn block(&mut self, tid: u32) {
        if let Some(t) = self.thread_mut(tid) {
            t.state = ThreadState::Blocked;
        }
        self.runq.retain(|&t| t != tid);
        if self.current == Some(tid) {
            self.current = None;
        }
    }

    pub fn unblock(&mut self, tid: u32) {
        if let Some(t) = self.thread_mut(tid) {
            if t.state == ThreadState::Blocked {
                t.state = ThreadState::Ready;
            }
        }
        if !self.runq.contains(&tid) {
            self.runq.push_back(tid);
        }
    }

    pub fn exit(&mut self, tid: u32) {
        if let Some(t) = self.thread_mut(tid) {
            t.state = ThreadState::Exited;
        }
        self.runq.retain(|&t| t != tid);
        if self.current == Some(tid) {
            self.current = None;
        }
    }

    pub fn runnable(&self) -> usize {
        self.runq.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_robin_rotation() {
        let mut s = Scheduler::new();
        let a = s.spawn(1, "a", 16);
        let b = s.spawn(1, "b", 16);
        let c = s.spawn(2, "c", 16);
        let mut order = Vec::new();
        for _ in 0..6 {
            order.push(s.pick().unwrap());
            s.yield_current();
        }
        assert_eq!(order, alloc::vec![a, b, c, a, b, c]);
    }

    #[test]
    fn priority_wins() {
        let mut s = Scheduler::new();
        let low = s.spawn(1, "low", 24);
        let high = s.spawn(1, "high", 4);
        assert_eq!(s.pick(), Some(high));
        s.yield_current();
        assert_eq!(s.pick(), Some(high), "high priority runs again before low");
        s.block(high);
        assert_eq!(s.pick(), Some(low));
    }

    #[test]
    fn blocked_threads_do_not_run() {
        let mut s = Scheduler::new();
        let t = s.spawn(1, "t", 8);
        s.block(t);
        assert_eq!(s.pick(), None);
        s.unblock(t);
        assert_eq!(s.pick(), Some(t));
        s.exit(t);
        assert_eq!(s.pick(), None);
        assert_eq!(s.thread(t).unwrap().state, ThreadState::Exited);
    }
}
