//! Bounded, in-memory ledger for bridge-owned media jobs. This module never starts jobs.
use std::collections::VecDeque;
use std::num::NonZeroU64;
pub const CAPACITY: usize = 64;
pub type JobId = NonZeroU64;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Probe,
    Preview,
    Export,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Queued,
    Running,
    Succeeded,
    Failed,
    Cancelled,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Start,
    Succeed,
    Fail,
    Cancel,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Full,
    Exhausted,
    Unknown,
    InvalidTransition,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Job {
    pub id: JobId,
    pub kind: Kind,
    pub state: State,
}
#[derive(Debug, Default)]
pub struct Ledger {
    jobs: VecDeque<Job>,
    last_id: u64,
}
impl Ledger {
    pub fn enqueue(&mut self, kind: Kind) -> Result<JobId, Error> {
        let id = self
            .last_id
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Exhausted)?;
        if self.jobs.len() >= CAPACITY {
            let slot = self
                .jobs
                .iter()
                .position(|j| {
                    matches!(j.state, State::Succeeded | State::Failed | State::Cancelled)
                })
                .ok_or(Error::Full)?;
            self.jobs.remove(slot);
        }
        self.jobs.push_back(Job {
            id,
            kind,
            state: State::Queued,
        });
        self.last_id = id.get();
        Ok(id)
    }
    pub fn snapshot(&self, id: JobId) -> Option<Job> {
        self.jobs.iter().find(|j| j.id == id).copied()
    }
    pub fn record(&mut self, id: JobId, event: Event) -> Result<State, Error> {
        let job = self
            .jobs
            .iter_mut()
            .find(|j| j.id == id)
            .ok_or(Error::Unknown)?;
        job.state = match (job.state, event) {
            (State::Queued, Event::Start) => State::Running,
            (State::Running, Event::Succeed) => State::Succeeded,
            (State::Running, Event::Fail) => State::Failed,
            (State::Queued | State::Running, Event::Cancel) => State::Cancelled,
            _ => return Err(Error::InvalidTransition),
        };
        Ok(job.state)
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn transitions() {
        for (event, expected) in [
            (Event::Succeed, State::Succeeded),
            (Event::Fail, State::Failed),
            (Event::Cancel, State::Cancelled),
        ] {
            let mut l = Ledger::default();
            let id = l.enqueue(Kind::Preview).unwrap();
            assert_eq!(l.record(id, Event::Succeed), Err(Error::InvalidTransition));
            assert_eq!(l.record(id, Event::Start), Ok(State::Running));
            assert_eq!(l.record(id, event), Ok(expected));
            assert_eq!(l.record(id, Event::Start), Err(Error::InvalidTransition));
            assert_eq!(l.snapshot(id).unwrap().state, expected);
        }
    }
    #[test]
    fn cap_preserves_active() {
        let mut l = Ledger::default();
        let first = l.enqueue(Kind::Probe).unwrap();
        let second = l.enqueue(Kind::Export).unwrap();
        for _ in 2..CAPACITY {
            l.enqueue(Kind::Probe).unwrap();
        }
        assert_eq!(l.enqueue(Kind::Preview), Err(Error::Full));
        l.record(second, Event::Cancel).unwrap();
        let new = l.enqueue(Kind::Preview).unwrap();
        assert!(new > second && l.snapshot(first).is_some() && l.snapshot(second).is_none());
        assert_eq!(l.record(second, Event::Start), Err(Error::Unknown));
    }
    #[test]
    fn exhausted_ids_do_not_wrap() {
        let mut l = Ledger {
            last_id: u64::MAX,
            ..Ledger::default()
        };
        assert_eq!(l.enqueue(Kind::Export), Err(Error::Exhausted));
        assert!(l.jobs.is_empty());
    }
}
