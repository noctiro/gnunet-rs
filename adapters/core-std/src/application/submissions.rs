//! Per-peer plaintext queues and the ordered heads that can use TRANSPORT credit.

use gnunet_types::Error;
use gnunet_wire::official::core::{OwnedSendMessages, PeerId, SendInput, SendMessages};
use std::{
    collections::{HashMap, VecDeque, hash_map},
    mem,
};

/// Local queue position, independent of the request ID on the wire.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct SubmissionId(u64);

#[derive(Clone, Copy)]
pub(crate) struct Submission {
    id: SubmissionId,
    pub(crate) peer: PeerId,
    pub(crate) bytes: usize,
}

pub(crate) struct Plaintext<'a> {
    pub(crate) priority: u32,
    pub(crate) messages: SendMessages<'a>,
}

struct Entry {
    id: SubmissionId,
    priority: u32,
    messages: OwnedSendMessages,
}

impl Entry {
    fn submission(&self, peer: PeerId) -> Submission {
        Submission {
            id: self.id,
            peer,
            bytes: self.messages.bytes().len(),
        }
    }
}

struct Lane {
    head: Entry,
    tail: VecDeque<Entry>,
    retained_bytes: usize,
}

#[derive(Default)]
struct ReadyHeads(VecDeque<Submission>);

impl ReadyHeads {
    fn reserve_lanes(&mut self, lanes: usize) -> Result<(), Error> {
        self.0
            .try_reserve(lanes - self.0.len())
            .map_err(|_| Error::Capacity)
    }

    fn position(&self, id: SubmissionId) -> Result<usize, usize> {
        self.0.binary_search_by_key(&id, |head| head.id)
    }

    fn push_new(&mut self, head: Submission) {
        // A newly admitted submission always has the greatest sequence number.
        self.0.push_back(head);
    }

    fn arm(&mut self, head: Submission) {
        if self.0.back().is_none_or(|last| last.id < head.id) {
            self.0.push_back(head);
        } else if let Err(at) = self.position(head.id) {
            self.0.insert(at, head);
        }
    }

    fn disarm(&mut self, id: SubmissionId) -> bool {
        if self.0.front().is_some_and(|head| head.id == id) {
            return self.0.pop_front().is_some();
        }
        self.position(id)
            .is_ok_and(|at| self.0.remove(at).is_some())
    }

    fn find(&self, mut fits: impl FnMut(usize) -> bool) -> Option<Submission> {
        self.0.iter().find(|head| fits(head.bytes)).copied()
    }
}

pub(super) struct Submissions {
    lanes: HashMap<PeerId, Lane>,
    // Only compact head descriptors move; plaintext and tails stay in their
    // peer's lane. Reserve room when a lane starts, including lanes not yet ready.
    ready: ReadyHeads,
    count: usize,
    max_frames: usize,
    next: u64,
}

pub(super) enum Admission {
    Queued { retained_bytes: usize },
    Full,
}

impl Submissions {
    pub(super) fn new(max_frames: usize) -> Self {
        Self {
            lanes: HashMap::new(),
            ready: ReadyHeads::default(),
            count: 0,
            max_frames,
            next: 0,
        }
    }

    pub(super) fn is_full(&self) -> bool {
        self.count == self.max_frames
    }

    pub(super) fn push(
        &mut self,
        peer: PeerId,
        priority: u32,
        body: SendInput<'_>,
        backing_limit: usize,
        ready: impl FnOnce() -> bool,
    ) -> Result<Admission, Error> {
        let messages = body.messages();
        messages.check_remote()?;
        if self.is_full() {
            return Ok(Admission::Full);
        }
        let next = self.next.checked_add(1).ok_or(Error::Overflow)?;
        // Retaining the body may detach the RX frame. Reserve a queue slot first.
        let make_entry = || -> Result<Entry, Error> {
            Ok(Entry {
                id: SubmissionId(self.next),
                priority,
                messages: body.retain(backing_limit)?,
            })
        };
        let retained_bytes = if let Some(lane) = self.lanes.get_mut(&peer) {
            lane.tail.try_reserve(1).map_err(|_| Error::Capacity)?;
            let entry = make_entry()?;
            let retained_bytes = entry.messages.retained_bytes();
            lane.tail.push_back(entry);
            lane.retained_bytes += retained_bytes;
            retained_bytes
        } else {
            self.lanes.try_reserve(1).map_err(|_| Error::Capacity)?;
            self.ready.reserve_lanes(self.lanes.len() + 1)?;
            let head = make_entry()?;
            let retained_bytes = head.messages.retained_bytes();
            if ready() {
                self.ready.push_new(head.submission(peer));
            }
            self.lanes.insert(
                peer,
                Lane {
                    head,
                    tail: VecDeque::new(),
                    retained_bytes,
                },
            );
            retained_bytes
        };
        self.count += 1;
        self.next = next;
        Ok(Admission::Queued { retained_bytes })
    }

    pub(super) fn set_ready(&mut self, peer: PeerId, ready: bool) {
        if let Some(lane) = self.lanes.get(&peer) {
            if ready {
                self.ready.arm(lane.head.submission(peer));
            } else {
                self.ready.disarm(lane.head.id);
            }
        }
    }

    pub(super) fn find(&self, fits: impl FnMut(usize) -> bool) -> Option<Submission> {
        self.ready.find(fits)
    }

    pub(super) fn get(&self, submission: Submission) -> Option<Plaintext<'_>> {
        let head = &self.lanes.get(&submission.peer)?.head;
        (head.id == submission.id).then(|| Plaintext {
            priority: head.priority,
            messages: head.messages.messages(),
        })
    }

    pub(super) fn take(&mut self, submission: Submission) -> Option<OwnedSendMessages> {
        let hash_map::Entry::Occupied(mut slot) = self.lanes.entry(submission.peer) else {
            return None;
        };
        let lane = slot.get_mut();
        if lane.head.id != submission.id || !self.ready.disarm(submission.id) {
            return None;
        }
        self.count -= 1;
        if let Some(next) = lane.tail.pop_front() {
            let old = mem::replace(&mut lane.head, next);
            lane.retained_bytes -= old.messages.retained_bytes();
            self.ready.arm(lane.head.submission(submission.peer));
            Some(old.messages)
        } else {
            Some(slot.remove().head.messages)
        }
    }

    pub(super) fn discard(&mut self, peer: PeerId) -> usize {
        let Some(lane) = self.lanes.remove(&peer) else {
            return 0;
        };
        self.ready.disarm(lane.head.id);
        self.count -= 1 + lane.tail.len();
        lane.retained_bytes
    }

    #[cfg(test)]
    pub(super) fn has_pending(&self, peer: PeerId) -> bool {
        self.lanes.contains_key(&peer)
    }

    pub(super) fn clear(&mut self) {
        self.lanes = HashMap::new();
        self.ready = ReadyHeads::default();
        self.count = 0;
    }
}
