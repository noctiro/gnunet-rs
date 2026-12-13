//! Original payload owners indexed by the pure CORE send slot.

use super::{
    Message, PayloadState, Peer, ProtocolError, SendCompletion, SendId, SendOperation, SendSlot,
};
use gnunet_types::{
    Rejected,
    slot_heap::{Cell, Heap},
};
use gnunet_wire::official::core::SEND_PREFIX;
use std::mem;

#[derive(Clone, Copy)]
enum Payload {
    AwaitingReady,
    Granted,
    Queued { written: u16 },
}

pub(super) struct Pending<'a> {
    pub(super) operation: SendOperation<'a, Message>,
    peer: Peer<'a>,
    payload: Payload,
}

impl<'a> Pending<'a> {
    fn granted(&self) -> bool {
        matches!(self.payload, Payload::Granted)
    }

    pub(super) fn frame_bytes(&self) -> usize {
        SEND_PREFIX + self.operation.source().as_ref().len()
    }

    pub(super) fn prepared(&self) -> bool {
        matches!(self.payload, Payload::Queued { .. })
    }

    pub(super) fn written(&self) -> usize {
        match self.payload {
            Payload::Queued { written } => usize::from(written),
            Payload::AwaitingReady | Payload::Granted => 0,
        }
    }

    fn state(&self) -> PayloadState<'a> {
        PayloadState::record(
            self.peer,
            self.operation.id(),
            self.written(),
            self.frame_bytes(),
        )
    }

    fn write(&mut self, count: usize) -> Result<PayloadState<'a>, ProtocolError> {
        let Payload::Queued { written } = &mut self.payload else {
            return Err(ProtocolError::NotReady);
        };
        let count = u16::try_from(count).map_err(|_| ProtocolError::Overflow)?;
        *written = written.checked_add(count).ok_or(ProtocolError::Overflow)?;
        Ok(self.state())
    }
}

/// Metadata of the original row before its source leaves the owner.
pub(super) struct Resolved<'a> {
    pub(super) payload: PayloadState<'a>,
    pub(super) prepared: bool,
    pub(super) completion: SendCompletion<Message>,
}

#[derive(Default)]
struct Links {
    previous: Option<SendSlot>,
    next: Option<SendSlot>,
}

#[derive(Default)]
struct Slot<'a> {
    pending: Option<Pending<'a>>,
    order: Links,
    ready: Cell,
}

pub(super) struct Sends<'a> {
    rows: Vec<Slot<'a>>,
    limit: usize,
    // Loss reports every original in admission order, including reused slots.
    first: Option<SendSlot>,
    last: Option<SendSlot>,
    len: usize,
    bytes: usize,
    ready: Heap,
    // At most one progress event makes a send terminal before the next poll.
    terminal: Option<SendSlot>,
}

impl<'a> Sends<'a> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            rows: Vec::new(),
            limit,
            first: None,
            last: None,
            len: 0,
            bytes: 0,
            ready: Heap::default(),
            terminal: None,
        }
    }

    pub(super) fn reserve(&mut self, slot: SendSlot) -> Result<(), ProtocolError> {
        let needed = slot.index() + 1;
        if needed > self.limit {
            return Err(ProtocolError::Capacity);
        }
        let capacity = self.rows.capacity();
        if needed > capacity {
            let target = capacity.saturating_mul(2).max(needed).min(self.limit);
            self.rows
                .try_reserve_exact(target - self.rows.len())
                .map_err(|_| ProtocolError::Capacity)?;
        }
        if needed > self.rows.len() {
            self.rows.resize_with(needed, Slot::default);
        }
        Ok(())
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) const fn is_full(&self) -> bool {
        self.len >= self.limit
    }

    pub(super) const fn bytes(&self) -> usize {
        self.bytes
    }

    // Admission preflights this exact coordinate before the pure owner commits.
    pub(super) fn push(&mut self, operation: SendOperation<'a, Message>, peer: Peer<'a>) {
        let row = operation.id().slot();
        let index = row.index();
        let slot = &mut self.rows[index];
        debug_assert!(slot.pending.is_none());
        self.bytes += operation.source().retained_bytes();
        self.len += 1;
        slot.pending = Some(Pending {
            operation,
            peer,
            payload: Payload::AwaitingReady,
        });
        slot.order = Links {
            previous: self.last,
            next: None,
        };
        if let Some(last) = self.last {
            self.rows[last.index()].order.next = Some(row);
        } else {
            self.first = Some(row);
        }
        self.last = Some(row);
    }

    pub(super) fn find(&self, send: SendId<'_>) -> Result<SendSlot, ProtocolError> {
        let row = send.slot();
        (self.get(row)?.operation.id() == send)
            .then_some(row)
            .ok_or(ProtocolError::Stale)
    }

    pub(super) fn get(&self, row: SendSlot) -> Result<&Pending<'a>, ProtocolError> {
        self.rows
            .get(row.index())
            .and_then(|slot| slot.pending.as_ref())
            .ok_or(ProtocolError::Stale)
    }

    fn get_mut(&mut self, row: SendSlot) -> Result<&mut Pending<'a>, ProtocolError> {
        self.rows
            .get_mut(row.index())
            .and_then(|slot| slot.pending.as_mut())
            .ok_or(ProtocolError::Stale)
    }

    pub(super) fn write(
        &mut self,
        row: SendSlot,
        count: usize,
    ) -> Result<PayloadState<'a>, ProtocolError> {
        self.get_mut(row)?.write(count)
    }

    fn update_ready(&mut self, row: SendSlot) {
        self.ready.update(
            &mut self.rows,
            row.index(),
            |slot| &mut slot.ready,
            |slot, _| {
                let pending = slot.pending.as_ref()?;
                pending.granted().then(|| pending.operation.id().sequence())
            },
        );
    }

    pub(super) fn next_payload(&self) -> Option<SendSlot> {
        // Recover the original typed coordinate from this heap entry's owner.
        let index = self.ready.first(&self.rows, |slot| &slot.ready)?;
        Some(self.rows[index].pending.as_ref()?.operation.id().slot())
    }

    pub(super) fn grant(&mut self, row: SendSlot) -> Result<(), ProtocolError> {
        let pending = self.get_mut(row)?;
        if !matches!(pending.payload, Payload::AwaitingReady) {
            return Err(ProtocolError::Conflict);
        }
        pending.payload = Payload::Granted;
        self.update_ready(row);
        Ok(())
    }

    pub(super) fn queue_payload(
        &mut self,
        row: SendSlot,
        admit: impl FnOnce(&Pending<'a>) -> Result<(), ProtocolError>,
    ) -> Result<(), ProtocolError> {
        if self.next_payload() != Some(row) {
            return Err(ProtocolError::Conflict);
        }
        let pending = self.get_mut(row)?;
        admit(pending)?;
        pending.payload = Payload::Queued { written: 0 };
        self.update_ready(row);
        Ok(())
    }

    pub(super) fn mark_terminal(&mut self, row: SendSlot) -> Result<(), ProtocolError> {
        if self.terminal.is_some_and(|original| original != row) {
            return Err(ProtocolError::Conflict);
        }
        self.terminal = Some(row);
        Ok(())
    }

    pub(super) const fn terminal(&self) -> Option<SendSlot> {
        self.terminal
    }

    pub(super) const fn drain_head(&self) -> Option<SendSlot> {
        self.first
    }

    /// Settle the original pure operation. Refusal restores the same row,
    /// order and source without changing which sends are runnable.
    pub(super) fn resolve(
        &mut self,
        row: SendSlot,
        finish: impl FnOnce(
            SendOperation<'a, Message>,
        )
            -> Result<SendCompletion<Message>, Rejected<SendOperation<'a, Message>>>,
    ) -> Result<Resolved<'a>, ProtocolError> {
        let mut pending = self
            .rows
            .get_mut(row.index())
            .and_then(|slot| slot.pending.take())
            .ok_or(ProtocolError::Stale)?;
        let charge = pending.operation.source().retained_bytes();
        let prepared = pending.prepared();
        let payload = pending.state();
        let granted = pending.granted();
        let completion = match finish(pending.operation) {
            Ok(completion) => completion,
            Err(rejected) => {
                pending.operation = rejected.value;
                self.rows[row.index()].pending = Some(pending);
                return Err(rejected.reason);
            }
        };
        self.unlink(row);
        self.bytes -= charge;
        self.len -= 1;
        if granted {
            self.update_ready(row);
        }
        if self.terminal == Some(row) {
            self.terminal = None;
        }
        Ok(Resolved {
            payload,
            prepared,
            completion,
        })
    }

    fn unlink(&mut self, row: SendSlot) {
        let Links { previous, next } = mem::take(&mut self.rows[row.index()].order);
        if let Some(previous) = previous {
            self.rows[previous.index()].order.next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            self.rows[next.index()].order.previous = previous;
        } else {
            self.last = previous;
        }
    }
}
