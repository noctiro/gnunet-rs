//! Live callback storage, deadlines and original reply ownership.
mod schedule;

use crate::{Limits, ipc};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::{Error as Fault, Rejected};
use schedule::{Entry, Membership, Schedule};
use std::{collections::HashMap, mem, num::NonZeroU64, time::Duration};
use tokio::time::Instant;

// A position addresses a live row only; the service ID and serial grant authority.
pub(super) const MAX_REQUESTS: usize = u16::MAX as usize + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Key {
    pub(super) id: [u8; 8],
    pub(super) serial: NonZeroU64,
}

enum Reply {
    Awaiting,
    Ready(OwnedFrame),
    Writing { remaining: usize, charge: usize },
}

impl Reply {
    fn charge(&self) -> usize {
        match self {
            Self::Awaiting => 0,
            Self::Ready(frame) => frame.retained_bytes(),
            Self::Writing { charge, .. } => *charge,
        }
    }
}

struct Callback {
    key: Key,
    // An active callback has a canonical deadline. During drain, only the
    // native deadline remains, capped by the original hard bound.
    canonical: Option<NonZeroU64>,
    native: Instant,
    reply: Reply,
}

pub(super) enum ReplyRefusal {
    Protocol(Fault),
    Clock(Fault),
}

impl From<Fault> for ReplyRefusal {
    fn from(error: Fault) -> Self {
        Self::Protocol(error)
    }
}

pub(super) struct Callbacks {
    rows: Vec<Entry>,
    by_id: HashMap<[u8; 8], u16>,
    schedule: Schedule,
    limit: usize,
    byte_limit: usize,
    bytes: usize,
    may_answer: bool,
    reply_limit: ipc::ReplyLimit,
}

pub(super) struct Admission<'a> {
    owner: &'a mut Callbacks,
    id: [u8; 8],
    position: u16,
}

impl Admission<'_> {
    pub(super) fn insert(self, serial: NonZeroU64, until: NonZeroU64, hard: Instant) -> Key {
        let key = Key {
            id: self.id,
            serial,
        };
        self.owner.rows.push(Entry::new(Callback {
            key,
            canonical: Some(until),
            native: hard,
            reply: Reply::Awaiting,
        }));
        let previous = self.owner.by_id.insert(self.id, self.position);
        debug_assert!(previous.is_none());
        self.owner.schedule.timing(
            &mut self.owner.rows,
            usize::from(self.position),
            Membership::Live,
        );
        key
    }
}

impl Callbacks {
    pub(super) fn new(limits: Limits, flags: u32, reply_limit: ipc::ReplyLimit) -> Self {
        Self {
            rows: Vec::new(),
            by_id: HashMap::new(),
            schedule: Schedule::default(),
            limit: limits.requests,
            byte_limit: limits.source_bytes,
            bytes: 0,
            may_answer: flags & (ipc::PRE_RESOLUTION | ipc::POST_RESOLUTION) != 0,
            reply_limit,
        }
    }

    pub(super) const fn reply_limit(&self) -> ipc::ReplyLimit {
        self.reply_limit
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.len() == self.limit
    }

    pub(super) fn clear(&mut self) -> usize {
        let count = self.rows.len();
        self.rows = Vec::new();
        self.by_id = HashMap::new();
        self.schedule = Schedule::default();
        self.bytes = 0;
        count
    }

    pub(super) fn reserve(&mut self, id: [u8; 8]) -> Result<Admission<'_>, Fault> {
        if self.by_id.contains_key(&id) {
            return Err(Fault::Replay);
        }
        let position = u16::try_from(self.rows.len()).map_err(|_| Fault::Capacity)?;
        try_reserve_bounded(&mut self.rows, self.limit, 1)?;
        self.by_id.try_reserve(1).map_err(|_| Fault::Capacity)?;
        Ok(Admission {
            owner: self,
            id,
            position,
        })
    }

    fn position(&self, key: Key) -> Result<usize, Fault> {
        let position = usize::from(*self.by_id.get(&key.id).ok_or(Fault::Stale)?);
        (self.rows[position].callback.key == key)
            .then_some(position)
            .ok_or(Fault::Stale)
    }

    pub(super) fn reply(
        &mut self,
        key: Key,
        decision: ipc::Decision<'_>,
        sample: impl FnOnce() -> Result<u64, Fault>,
    ) -> Result<(), ReplyRefusal> {
        let position = self.position(key)?;
        let callback = &self.rows[position].callback;
        let until = callback.canonical.ok_or(Fault::Deadline)?;
        if Instant::now() >= callback.native {
            return Err(Fault::Deadline.into());
        }
        let now = sample().map_err(ReplyRefusal::Clock)?;
        if now >= until.get() || Instant::now() >= callback.native {
            return Err(Fault::Deadline.into());
        }
        self.encode_reply(position, decision)?;
        Ok(())
    }

    fn encode_reply(&mut self, position: usize, decision: ipc::Decision<'_>) -> Result<(), Fault> {
        let callback = &mut self.rows[position].callback;
        if !matches!(callback.reply, Reply::Awaiting) {
            return Err(Fault::Replay);
        }
        if let ipc::Decision::Answer(dns) = decision {
            if !self.may_answer {
                return Err(Fault::PermissionDenied);
            }
            if dns.len() > self.reply_limit.answer_bytes() {
                return Err(Fault::TooLarge);
            }
        }
        let request = ipc::Request::Reply {
            id: callback.key.id,
            decision,
        };
        let size = request.encoded_len()?;
        let available = self
            .byte_limit
            .checked_sub(self.bytes)
            .ok_or(Fault::Conflict)?;
        if size > available {
            return Err(Fault::Capacity);
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(size).map_err(|_| Fault::Capacity)?;
        if bytes.capacity() > available {
            return Err(Fault::Capacity);
        }
        bytes.resize(size, 0);
        request.encode(&mut bytes)?;
        self.bytes += bytes.capacity();
        callback.reply = Reply::Ready(OwnedFrame::new(bytes));
        self.schedule
            .output(&mut self.rows, position, Membership::Live);
        Ok(())
    }

    pub(super) fn next_native(&self) -> Option<Instant> {
        self.schedule.next_native(&self.rows)
    }

    pub(super) fn expire(
        &mut self,
        now: u64,
        grace: Duration,
        mut discard_unwritten: impl FnMut(Key) -> Result<(), Fault>,
    ) -> Result<Option<Key>, Fault> {
        // Quarantine all expired originals before selecting any next output.
        // An already exposed answer cannot be replaced by a Drop on this MQ.
        if let Some(mut position) = self.schedule.due(&self.rows, now) {
            let drain = Instant::now().checked_add(grace).ok_or(Fault::Overflow)?;
            loop {
                let callback = &mut self.rows[position].callback;
                if matches!(callback.reply, Reply::Writing { .. }) {
                    discard_unwritten(callback.key)?;
                }
                self.bytes = self
                    .bytes
                    .checked_sub(callback.reply.charge())
                    .ok_or(Fault::Conflict)?;
                callback.reply = Reply::Awaiting;
                callback.canonical = None;
                callback.native = callback.native.min(drain);
                self.schedule
                    .timing(&mut self.rows, position, Membership::Live);
                self.schedule
                    .output(&mut self.rows, position, Membership::Live);
                let Some(next) = self.schedule.due(&self.rows, now) else {
                    break;
                };
                position = next;
            }
        }

        let Some(position) = self.schedule.next_drop(&self.rows) else {
            return Ok(None);
        };
        match self.encode_reply(position, ipc::Decision::Drop) {
            Ok(()) => Ok(Some(self.rows[position].callback.key)),
            // A later write can make room without renewing the drain bound.
            Err(Fault::Capacity) => Ok(None),
            Err(error) => Err(error),
        }
    }

    pub(super) fn queue_reply(
        &mut self,
        admit: impl FnOnce(Key, OwnedFrame) -> Result<(), Rejected<OwnedFrame>>,
    ) -> Result<(), Fault> {
        let Some(position) = self.schedule.next_reply(&self.rows) else {
            return Ok(());
        };
        let callback = &mut self.rows[position].callback;
        let Reply::Ready(frame) = mem::replace(&mut callback.reply, Reply::Awaiting) else {
            return Err(Fault::Conflict);
        };
        let remaining = frame.len();
        let charge = frame.retained_bytes();
        if let Err(rejected) = admit(callback.key, frame) {
            callback.reply = Reply::Ready(rejected.value);
            return Err(rejected.reason);
        }
        callback.reply = Reply::Writing { remaining, charge };
        self.schedule
            .output(&mut self.rows, position, Membership::Live);
        Ok(())
    }

    pub(super) fn written(&mut self, key: Key, bytes: usize, complete: bool) -> Result<(), Fault> {
        let position = self.position(key)?;
        let Reply::Writing { remaining, charge } = &mut self.rows[position].callback.reply else {
            return Err(Fault::Conflict);
        };
        let next = remaining.checked_sub(bytes).ok_or(Fault::Conflict)?;
        if complete != (next == 0) {
            return Err(Fault::Conflict);
        }
        *remaining = next;
        if complete {
            self.bytes = self.bytes.checked_sub(*charge).ok_or(Fault::Conflict)?;
            self.remove(position)?;
        }
        Ok(())
    }

    fn remove(&mut self, position: usize) -> Result<(), Fault> {
        let last = self.rows.len() - 1;
        self.schedule.remove(&mut self.rows, position);
        let previous = self.by_id.remove(&self.rows[position].callback.key.id);
        debug_assert_eq!(previous, Some(position as u16));
        if position != last {
            self.schedule.remove(&mut self.rows, last);
        }
        let tail = self.rows.pop().ok_or(Fault::Conflict)?;
        if position != last {
            // Rank cells belong to their position, even after its callback leaves.
            let slot = self
                .by_id
                .get_mut(&tail.callback.key.id)
                .ok_or(Fault::Conflict)?;
            *slot = position as u16;
            self.rows[position].callback = tail.callback;
            self.schedule
                .timing(&mut self.rows, position, Membership::Live);
            self.schedule
                .output(&mut self.rows, position, Membership::Live);
        }

        reclaim_sparse(&mut self.rows);
        let target = (self.by_id.len() * 2).max(4);
        if self.by_id.capacity() >= target * 2 {
            let mut compact = HashMap::with_hasher(self.by_id.hasher().clone());
            if compact.try_reserve(target).is_ok() {
                compact.extend(self.by_id.iter().map(|(id, position)| (*id, *position)));
                self.by_id = compact;
            }
        }
        Ok(())
    }
}
