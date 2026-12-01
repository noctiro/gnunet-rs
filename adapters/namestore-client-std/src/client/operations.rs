//! Original request lifecycles and their bounded scheduling indexes.
mod indexes;
mod state;

use super::Origin;
use crate::{
    Cancellation, Completion, Epoch, Kind, LocalReason, Operation, Outcome, Reply, SecretKey,
    Submission, scope::Scope,
};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::framing::{AdmissionFailure, OwnedFrame, WriteProgress};
use gnunet_types::Error as Fault;
use indexes::{COMPLETIONS, Indexes, LOGICAL, NATIVE, Order, SENDS};
pub(super) use state::OperationDeadline;
use state::{Cursor, Phase, Send, State};
use std::{mem, num::NonZeroU64, time::Duration};
use tokio::time::Instant;

pub(super) struct Retirement {
    pub(super) cancellation: Cancellation,
    pub(super) released: usize,
}

pub(super) struct Written {
    pub(super) kind: Kind,
    pub(super) request_id: Option<u32>,
    pub(super) len: usize,
    pub(super) retired: bool,
}

pub(super) struct ReplyTarget<'a, 'id> {
    pub(super) operation: Operation<'id>,
    pub(super) rid: u32,
    pub(super) kind: Kind,
    pub(super) zone: Option<&'a SecretKey>,
}

pub(super) struct Operations<'id> {
    scope: Scope<'id>,
    rows: PackedSlots<State>,
    indexes: Option<Indexes>,
    // Framing owns at most one outbound frame, so only one request can drain.
    drain: Option<PackedSlot>,
}

impl<'id> Operations<'id> {
    pub(super) fn new(scope: Scope<'id>, limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            scope,
            rows: PackedSlots::new(limit)?,
            indexes: None,
            drain: None,
        })
    }

    pub(super) const fn scope(&self) -> Scope<'id> {
        self.scope
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Result<&State, Fault> {
        self.rows.get(slot).ok_or(Fault::StaleGeneration)
    }

    pub(super) fn slot(&self, operation: Operation<'id>) -> Result<PackedSlot, Fault> {
        let slot = operation.slot;
        if !self.scope.same(operation.scope) || self.get(slot)?.serial != operation.serial {
            return Err(Fault::StaleGeneration);
        }
        Ok(slot)
    }

    fn token(scope: Scope<'id>, slot: PackedSlot, serial: NonZeroU64) -> Operation<'id> {
        Operation {
            scope,
            serial,
            slot,
        }
    }

    fn epoch_serial(&self, epoch: Epoch<'id>) -> Result<NonZeroU64, Fault> {
        self.scope
            .same(epoch.scope)
            .then_some(epoch.serial)
            .ok_or(Fault::StaleGeneration)
    }

    pub(super) fn reply_target(
        &self,
        slot: PackedSlot,
        epoch: Epoch<'id>,
    ) -> Result<ReplyTarget<'_, 'id>, Fault> {
        let state = self.get(slot)?;
        Ok(ReplyTarget {
            operation: Self::token(self.scope, slot, state.serial),
            rid: state.rid,
            kind: state.kind,
            zone: state.expected_zone(self.epoch_serial(epoch)?)?,
        })
    }

    pub(super) fn for_rid(&self, rid: u32) -> Option<PackedSlot> {
        if let Some(indexes) = &self.indexes {
            return indexes.for_rid(rid);
        }
        let (slot, state) = self.rows.at(0)?;
        (state.rid == rid && state.completion_order().is_none()).then_some(slot)
    }

    pub(super) fn insert(
        &mut self,
        rid: u32,
        kind: Kind,
        zone: Option<SecretKey>,
        frame: OwnedFrame,
        deadline: OperationDeadline,
    ) -> Result<Operation<'id>, Fault> {
        let len = u16::try_from(frame.len()).map_err(|_| Fault::TooLarge)?;
        let limit = self.rows.limit();
        // Most callers have no overlapping requests. Prepare indexes only on
        // transition to multiplexing, and publish nothing until all can fit.
        let mut new_indexes = None;
        if self.indexes.is_none()
            && let Some((slot, state)) = self.rows.at(0)
        {
            let mut indexes = Indexes::default();
            indexes.reserve(slot, limit)?;
            indexes.attach(&self.rows, slot, state);
            new_indexes = Some(indexes);
        }
        let entry = self.rows.reserve_entry_with_floor(1)?;
        let slot = entry.slot();
        if let Some(indexes) = self.indexes.as_mut().or(new_indexes.as_mut()) {
            indexes.reserve(slot, limit)?;
        }
        let operation = self.scope.operation(slot)?;
        entry.insert(State {
            serial: operation.serial,
            rid,
            kind,
            len,
            phase: Phase::Active {
                send: Send::Pending(frame),
                zone,
                deadline: Some(deadline),
            },
        });
        if let Some(indexes) = new_indexes {
            self.indexes = Some(indexes);
        }
        if let Some(indexes) = &mut self.indexes {
            let state = self.rows.get(slot).ok_or(Fault::StaleGeneration)?;
            indexes.attach(&self.rows, slot, state);
        }
        Ok(operation)
    }

    pub(super) fn pending_send(&self) -> Option<(PackedSlot, usize)> {
        let (_, slot) = self.first_order(SENDS)?;
        Some((slot, usize::from(self.rows.get(slot)?.len)))
    }

    pub(super) fn queue(
        &mut self,
        slot: PackedSlot,
        epoch: Epoch<'id>,
        enqueue: impl FnOnce(OwnedFrame, Origin<'id>) -> Result<(), AdmissionFailure<Origin<'id>>>,
    ) -> Result<(Operation<'id>, Option<u32>), Fault> {
        let serial = self.epoch_serial(epoch)?;
        let row = self.rows.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let operation = Self::token(self.scope, slot, row.serial);
        let Phase::Active { send, .. } = &mut row.phase else {
            return Err(Fault::Conflict);
        };
        let cursor = Cursor {
            epoch: serial,
            sent: 0,
        };
        let frame = match mem::replace(send, Send::Sending(cursor)) {
            Send::Pending(frame) => frame,
            original => {
                *send = original;
                return Err(Fault::Conflict);
            }
        };
        let origin = Origin::Request {
            epoch,
            operation,
            rid: row.rid,
        };
        if let Err(rejected) = enqueue(frame, origin) {
            *send = Send::Pending(rejected.value.0);
            return Err(rejected.reason);
        }
        let queued = (operation, row.request_id());
        if let Some(indexes) = &mut self.indexes {
            indexes.update(&self.rows, slot, SENDS);
        }
        Ok(queued)
    }

    pub(super) fn write(
        &mut self,
        operation: Operation<'id>,
        rid: u32,
        epoch: Epoch<'id>,
        progress: WriteProgress<Origin<'id>>,
    ) -> Result<Option<Written>, Fault> {
        let slot = self.slot(operation)?;
        let epoch = self.epoch_serial(epoch)?;
        let row = self.rows.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let len = usize::from(row.len);
        let (cursor, retired) = match &mut row.phase {
            Phase::Active {
                send: Send::Sending(cursor),
                ..
            } => (cursor, None),
            Phase::Draining { cursor, reason, .. } => (cursor, Some(*reason)),
            _ => return Err(Fault::StaleGeneration),
        };
        if cursor.epoch != epoch || row.rid != rid {
            return Err(Fault::StaleGeneration);
        }
        let sent = cursor
            .sent
            .checked_add(progress.bytes)
            .ok_or(Fault::Overflow)?;
        if sent > len || progress.complete != (sent == len) {
            return Err(Fault::Conflict);
        }
        cursor.sent = sent;
        if !progress.complete {
            return Ok(None);
        }
        let written = Written {
            kind: row.kind,
            request_id: row.request_id(),
            len,
            retired: retired.is_some(),
        };
        if let Some(reason) = retired {
            row.finish_local(reason);
            self.index_completion(slot, rid);
        } else if let Phase::Active { send, .. } = &mut row.phase {
            *send = Send::Awaiting(epoch);
        }
        Ok(Some(written))
    }

    pub(super) fn disarm_deadline(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        let state = self.rows.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let Phase::Active {
            send: Send::Awaiting(_),
            deadline,
            ..
        } = &mut state.phase
        else {
            return Err(Fault::Conflict);
        };
        *deadline = None;
        if let Some(indexes) = &mut self.indexes {
            indexes.update_deadlines(&self.rows, slot);
        }
        Ok(())
    }

    pub(super) fn retire(
        &mut self,
        slot: PackedSlot,
        reason: LocalReason,
        grace: Duration,
        withdraw: impl FnOnce(Operation<'id>) -> Result<(), Fault>,
    ) -> Result<Retirement, Fault> {
        let row = self.rows.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        let len = usize::from(row.len);
        let (cancellation, released) = match &row.phase {
            Phase::Complete { .. } => (Cancellation::Completed, 0),
            Phase::Draining { .. } => (Cancellation::Draining, 0),
            Phase::Active { send, deadline, .. } => match send {
                Send::Pending(_) => (Cancellation::Unsent, len),
                Send::Sending(cursor) if cursor.sent == 0 => {
                    withdraw(Self::token(self.scope, slot, row.serial))?;
                    (Cancellation::Unsent, len)
                }
                Send::Awaiting(_) => (Cancellation::Unknown, 0),
                Send::Sending(cursor) => {
                    if self.drain.is_some() {
                        return Err(Fault::Conflict);
                    }
                    let original = deadline.ok_or(Fault::Conflict)?;
                    let until = Instant::now()
                        .min(original.hard)
                        .checked_add(grace)
                        .ok_or(Fault::Overflow)?;
                    row.phase = Phase::Draining {
                        cursor: *cursor,
                        reason,
                        until,
                    };
                    self.drain = Some(slot);
                    if let Some(indexes) = &mut self.indexes {
                        indexes.update_deadlines(&self.rows, slot);
                    }
                    return Ok(Retirement {
                        cancellation: Cancellation::Draining,
                        released: 0,
                    });
                }
            },
        };
        if matches!(cancellation, Cancellation::Unsent | Cancellation::Unknown) {
            let rid = row.rid;
            row.finish_local(reason);
            self.index_completion(slot, rid);
        }
        Ok(Retirement {
            cancellation,
            released,
        })
    }

    pub(super) fn reply(&mut self, slot: PackedSlot, reply: Reply) -> Result<(), Fault> {
        let row = self.rows.get_mut(slot).ok_or(Fault::StaleGeneration)?;
        if !row.awaiting_reply() {
            return Err(Fault::Conflict);
        }
        let rid = row.rid;
        row.finish(Outcome::Reply(reply));
        self.index_completion(slot, rid);
        Ok(())
    }

    fn index_completion(&mut self, slot: PackedSlot, rid: u32) {
        if self.drain == Some(slot) {
            self.drain = None;
        }
        if let Some(indexes) = &mut self.indexes {
            indexes.finish(&self.rows, slot, rid);
        }
    }

    pub(super) fn complete(&mut self) -> Option<Completion<'id>> {
        let (_, slot) = self.first_order(COMPLETIONS)?;
        let state = self.rows.remove_retaining_initial_capacity(slot)?;
        if self.rows.is_empty() {
            self.indexes = None;
        } else if let Some(indexes) = &mut self.indexes {
            indexes.reclaim(&self.rows, slot);
            self.rows.reclaim_sparse_capacity();
        }
        let request_id = state.request_id();
        let Phase::Complete { epoch, outcome } = state.phase else {
            return None;
        };
        Some(Completion {
            operation: Self::token(self.scope, slot, state.serial),
            request_id,
            epoch: epoch.map(|serial| Epoch {
                scope: self.scope,
                serial,
            }),
            kind: state.kind,
            outcome,
        })
    }

    pub(super) fn invalidate(&mut self, reason: LocalReason) -> (usize, usize) {
        let (mut operations, mut exposed) = (0, 0);
        for position in 0..self.rows.len() {
            let Some((slot, row)) = self.rows.at_mut(position) else {
                break;
            };
            if row.completion_order().is_some() {
                continue;
            }
            operations += 1;
            exposed += usize::from(row.submission() != Submission::Unsent);
            let rid = row.rid;
            row.finish_local(reason);
            self.index_completion(slot, rid);
        }
        (operations, exposed)
    }

    pub(super) fn logical_deadline(&self) -> Option<u64> {
        self.first_order(LOGICAL).map(|(time, _)| time)
    }

    pub(super) fn native_deadline(&self) -> Option<Instant> {
        self.first_order(NATIVE).map(|(time, _)| time)
    }

    pub(super) fn drain_deadline(&self) -> Option<Instant> {
        let row = self.rows.get(self.drain?)?;
        match row.phase {
            Phase::Draining { until, .. } => Some(until),
            _ => None,
        }
    }

    pub(super) fn expired(&self, now: Option<u64>, native: Instant) -> Option<PackedSlot> {
        if let Some(now) = now
            && let Some((expires, slot)) = self.first_order(LOGICAL)
            && expires <= now
        {
            return Some(slot);
        }
        let (hard, slot) = self.first_order(NATIVE)?;
        (hard <= native).then_some(slot)
    }

    fn first_order<K: Ord>(&self, order: Order<K>) -> Option<(K, PackedSlot)> {
        if let Some(indexes) = &self.indexes {
            return indexes.first(&self.rows, order);
        }
        let (slot, row) = self.rows.at(0)?;
        Some((order.key(row)?, slot))
    }
}
