//! Original native clients, their ready directions and ordered deadlines.

mod alarms;
mod ready;

use super::{
    ClientId, DvFrame, Engine, Error, FrameStorage, Framed, Instant, RetirementCause, dv_bridge,
};
use alarms::Alarms;
pub(super) use gnunet_resources::PackedSlot as ClientSlot;
use gnunet_resources::{PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_service_runtime::framing::{ReadStep, StreamWriteProgress};
use gnunet_transport::dv_bridge::{SendId, Source};
use gnunet_types::Rejected;
use ready::{Ports, Ready};
use std::{
    io,
    ops::Index,
    task::{Context, Poll, Waker},
    time::Duration,
};

struct Input {
    hard: Instant,
    // A partial frame keeps the source observed at its first positive read.
    source: Option<Source>,
}

pub(super) struct Client {
    pub(super) id: ClientId,
    pub(super) io: Framed,
    pub(super) monitor: bool,
    lease: Instant,
    input: Option<Input>,
    output: Option<Instant>,
    dv: dv_bridge::Deadlines,
    ports: Ports,
}

impl Client {
    pub(super) const fn lease(&self) -> Instant {
        self.lease
    }

    pub(super) fn input(&self) -> Option<Instant> {
        self.input.as_ref().map(|input| input.hard)
    }

    pub(super) fn input_hard(&self) -> Instant {
        self.lease.min(self.input().unwrap_or(self.lease))
    }

    pub(super) fn dv_rx_source(&self) -> Option<&Source> {
        self.input.as_ref()?.source.as_ref()
    }

    pub(super) const fn output(&self) -> Option<Instant> {
        self.output
    }

    fn native_target(&self) -> Instant {
        self.input_hard().min(self.output.unwrap_or(self.lease))
    }

    fn change_native(&mut self, change: impl FnOnce(&mut Self)) -> bool {
        let before = self.native_target();
        change(self);
        before != self.native_target()
    }
}

pub(super) enum DvWake {
    Idle,
    At(Instant),
    Expired {
        client: ClientSlot,
        cause: RetirementCause,
    },
}

pub(super) enum ReadStatus {
    Progress,
    Closed,
}

pub(super) struct Clients {
    rows: PackedSlots<Client>,
    // Preserve admission order for ID lookup and simultaneous native expiry.
    order: Vec<ClientSlot>,
    alarms: Alarms,
    ready: Ready,
}

impl Clients {
    pub(super) fn new(maximum: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(maximum)?,
            order: Vec::new(),
            alarms: Alarms::default(),
            ready: Ready::new(maximum)?,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &Client> {
        self.order.iter().map(|&slot| &self[slot])
    }

    pub(super) fn slot_at(&self, rank: usize) -> Option<ClientSlot> {
        self.order.get(rank).copied()
    }

    pub(super) fn last(&self) -> Option<ClientSlot> {
        self.order.last().copied()
    }

    fn rank(&self, serial: u64) -> Option<usize> {
        self.order
            .binary_search_by_key(&serial, |&slot| self[slot].id.diagnostic())
            .ok()
    }

    pub(super) fn slot_of(&self, id: &ClientId) -> Option<ClientSlot> {
        let slot = self.slot_at(self.rank(id.diagnostic())?)?;
        (self[slot].id == *id).then_some(slot)
    }

    pub(super) fn admit(
        &mut self,
        engine: &mut Engine,
        io: Framed,
        lease: Instant,
    ) -> Result<ClientId, Error> {
        let limit = self.rows.limit();
        let extent = self.rows.extent();
        let entry = self.rows.reserve_entry_with_floor(1)?;
        let slot = entry.slot();
        self.alarms.reserve(slot, limit)?;
        self.ready.reserve(slot)?;
        try_reserve_bounded(&mut self.order, limit, 1)?;
        let ports = self.ready.install(slot)?;
        let id = match engine.accept() {
            Ok(id) => id,
            Err(error) => {
                self.ready.remove(slot, extent);
                return Err(error);
            }
        };
        let slot = entry.insert(Client {
            id: id.clone(),
            io,
            monitor: false,
            lease,
            input: None,
            output: None,
            dv: dv_bridge::Deadlines::default(),
            ports,
        });
        debug_assert!(
            self.order
                .last()
                .is_none_or(|&last| self[last].id.diagnostic() < id.diagnostic())
        );
        self.order.push(slot);
        self.alarms.update_native(&self.rows, slot);
        Ok(id)
    }

    pub(super) fn remove(&mut self, slot: ClientSlot) -> Option<Client> {
        let rank = self.rank(self.rows.get(slot)?.id.diagnostic())?;
        debug_assert_eq!(self.order[rank], slot);
        self.order.remove(rank);
        let client = self.rows.remove(slot)?;
        self.ready.remove(slot, self.rows.extent());
        self.alarms.remove(&self.rows, slot);
        if self.rows.is_empty() {
            self.order = Vec::new();
        } else {
            reclaim_sparse(&mut self.order);
            self.rows.reclaim_sparse_capacity_above(1);
        }
        Some(client)
    }

    #[expect(
        clippy::expect_used,
        reason = "This owner's indexes name live rows; an absent row violates the admission or retirement order"
    )]
    fn live_mut(rows: &mut PackedSlots<Client>, slot: ClientSlot) -> &mut Client {
        rows.get_mut(slot)
            .expect("indexed native slot must be occupied")
    }

    pub(super) fn io_mut(&mut self, slot: ClientSlot) -> &mut Framed {
        &mut Self::live_mut(&mut self.rows, slot).io
    }

    pub(super) fn mark_monitor(&mut self, slot: ClientSlot) {
        Self::live_mut(&mut self.rows, slot).monitor = true;
    }

    pub(super) fn begin_turn(&self, waker: &Waker) -> (bool, bool) {
        if self.is_empty() {
            (false, false)
        } else {
            self.ready.begin(waker)
        }
    }

    pub(super) fn begin_writes(&self, waker: &Waker) {
        if !self.is_empty() {
            self.ready.begin_writes(waker);
        }
    }

    pub(super) fn next_read(&self) -> Option<ClientSlot> {
        self.ready.next_read()
    }

    pub(super) fn next_write(&self) -> Option<ClientSlot> {
        self.ready.next_write()
    }

    pub(super) fn schedule_write(&self, slot: ClientSlot) {
        self.ready.schedule_write(slot);
    }

    pub(super) fn poll_read(
        &mut self,
        slot: ClientSlot,
        bound: Duration,
        source: Option<&Source>,
    ) -> Poll<Result<ReadStatus, Error>> {
        let client = Self::live_mut(&mut self.rows, slot);
        match client
            .io
            .poll_read_status(&mut Context::from_waker(&client.ports.read))
        {
            Poll::Ready(Ok(ReadStep::Progress { bytes, complete })) => {
                let dv = if complete {
                    client.io.frame().and_then(dv_bridge::classify_dv)
                } else {
                    None
                };
                self.ready.read_progress(slot, dv == Some(DvFrame::Direct));
                let deadline_changed = if complete && dv.is_none() {
                    client.change_native(|client| client.input = None)
                } else if bytes > 0 && client.input.is_none() {
                    let hard = Instant::now().checked_add(bound).ok_or(Error::Overflow)?;
                    client.change_native(|client| {
                        client.input = Some(Input {
                            hard,
                            source: source.cloned(),
                        });
                    })
                } else {
                    false
                };
                if deadline_changed {
                    self.alarms.update_native(&self.rows, slot);
                }
                Poll::Ready(Ok(ReadStatus::Progress))
            }
            Poll::Ready(Ok(ReadStep::Eof) | Err(_)) => Poll::Ready(Ok(ReadStatus::Closed)),
            Poll::Pending => Poll::Pending,
        }
    }

    pub(super) fn poll_write(
        &mut self,
        slot: ClientSlot,
        observe: impl FnMut(&SendId, usize, bool),
    ) -> Poll<io::Result<StreamWriteProgress>> {
        let client = Self::live_mut(&mut self.rows, slot);
        let result = client
            .io
            .poll_write_observed(&mut Context::from_waker(&client.ports.write), observe);
        if matches!(result, Poll::Ready(Ok(_))) && client.io.queued_frames() != 0 {
            self.schedule_write(slot);
        }
        result
    }

    pub(super) fn queue(
        &mut self,
        slot: ClientSlot,
        frame: FrameStorage,
        send: Option<SendId>,
    ) -> Result<(), Rejected<FrameStorage>> {
        let io = self.io_mut(slot);
        let start = io.queued_frames() == 0;
        io.queue_tagged(frame, send)?;
        if start {
            self.schedule_write(slot);
        }
        Ok(())
    }

    fn change_native(&mut self, slot: ClientSlot, change: impl FnOnce(&mut Client)) {
        if Self::live_mut(&mut self.rows, slot).change_native(change) {
            self.alarms.update_native(&self.rows, slot);
        }
    }

    #[cfg(test)]
    pub(super) fn start_input(&mut self, slot: ClientSlot, hard: Instant, source: Option<Source>) {
        self.change_native(slot, |client| {
            if client.input.is_none() {
                client.input = Some(Input { hard, source });
            }
        });
    }

    pub(super) fn block_retained_input(&mut self, slot: ClientSlot) {
        if self
            .rows
            .get(slot)
            .is_some_and(|client| client.io.frame().is_some())
        {
            self.ready.block_input(slot);
        }
    }

    pub(super) fn release_input(&mut self, slot: ClientSlot) {
        self.change_native(slot, |client| {
            client.io.release();
            client.input = None;
        });
        self.ready.release_input(slot);
    }

    pub(super) fn next_dv_input(&self, cursor: &mut usize) -> Option<ClientId> {
        let slot = self.ready.next_dv(cursor)?;
        Some(self[slot].id.clone())
    }

    pub(super) fn set_output(&mut self, slot: ClientSlot, at: Option<Instant>) {
        self.change_native(slot, |client| client.output = at);
    }

    pub(super) fn native_target(&self) -> Option<Instant> {
        self.alarms.native_target(&self.rows)
    }

    pub(super) fn first_expired(&self, now: Instant) -> Option<ClientSlot> {
        self.native_target().filter(|&at| at <= now)?;
        // If several bounds elapsed, retire by original admission order.
        self.order
            .iter()
            .copied()
            .find(|&slot| self[slot].native_target() <= now)
    }

    fn change_dv(&mut self, slot: ClientSlot, change: impl FnOnce(&mut dv_bridge::Deadlines)) {
        let deadlines = &mut Self::live_mut(&mut self.rows, slot).dv;
        let before = deadlines.first_target();
        change(deadlines);
        if before != deadlines.first_target() {
            self.alarms.update_dv(&self.rows, slot);
        }
    }

    pub(super) fn reserve_dv(&mut self, slot: ClientSlot) -> Result<(), Error> {
        Self::live_mut(&mut self.rows, slot).dv.reserve()
    }

    pub(super) fn push_dv(&mut self, slot: ClientSlot, debt: dv_bridge::Debt, hard: Instant) {
        self.change_dv(slot, |deadlines| deadlines.push(debt, hard));
    }

    pub(super) fn remove_dv(&mut self, slot: ClientSlot, debt: &dv_bridge::Debt) {
        self.change_dv(slot, |deadlines| deadlines.remove(debt));
    }

    pub(super) fn dv_wake(&mut self, engine: &Engine, now: Instant) -> Result<DvWake, Error> {
        while let Some(slot) = self.alarms.first_dv() {
            let client = Self::live_mut(&mut self.rows, slot);
            let before = client.dv.first_target();
            // The engine can complete debt independently. Skip settled heads
            // only at the heap root; no connection with a later bound can win.
            let pending = client.dv.first_pending(engine);
            if before != pending.map(|(at, _)| at) {
                self.alarms.update_dv(&self.rows, slot);
                continue;
            }
            let (hard, debt) = pending.ok_or(Error::Stale)?;
            if now < hard {
                return Ok(DvWake::At(hard));
            }
            return Ok(DvWake::Expired {
                client: slot,
                cause: RetirementCause::DvDeadline {
                    work: debt.work(engine)?,
                    hard,
                },
            });
        }
        Ok(DvWake::Idle)
    }
}

impl Index<ClientSlot> for Clients {
    type Output = Client;

    #[expect(
        clippy::expect_used,
        reason = "This owner's indexes name live rows; an absent row violates the admission or retirement order"
    )]
    fn index(&self, slot: ClientSlot) -> &Self::Output {
        self.rows
            .get(slot)
            .expect("indexed native slot must be occupied")
    }
}
