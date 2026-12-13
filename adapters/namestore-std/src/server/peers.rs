//! Physical NAMESTORE clients, monitor membership and native I/O deadlines.

use super::{
    Client, Core, Error, Fault, Item, Limits,
    streams::{self, MonitorState, Streams, Target},
};
use gnunet_namestore::{Change, Monitor, StreamProgress, Write, ZoneIterator};
use gnunet_resources::{PackedSlot, PackedSlotSet};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Class, Framed, WriteProgress},
    readiness::{FramedSources, OutputDeadline},
};
use std::{collections::VecDeque, task::Waker, time::Duration};
use tokio::time::Instant;

#[derive(Clone, Copy)]
pub(super) struct Origin {
    client: u64,
    pub(super) write: u64,
}

struct Flight {
    native: u64,
    stream: Option<(Target, Write)>,
}

pub(super) enum OutputProgress {
    Idle,
    Advanced,
    Queued { client: Client, write: u64 },
}

pub(super) struct Peer {
    pub(super) client: Client,
    pub(super) io: Framed<Origin>,
    output: VecDeque<Item>,
    flights: VecDeque<Flight>,
    pub(super) streams: Streams,
    next_write: u64,
    pub(super) read_first: bool,
}

pub(super) struct Input<'a> {
    pub(super) frame: &'a [u8],
    pub(super) client: &'a Client,
    streams: &'a mut Streams,
    monitors: &'a mut PackedSlotSet,
    slot: PackedSlot,
}

impl Input<'_> {
    pub(super) fn start_iterator(
        &mut self,
        request: u32,
        open: impl FnOnce() -> Result<ZoneIterator, Fault>,
    ) -> Result<(), Fault> {
        self.streams.start_iterator(request, open)
    }

    pub(super) fn iterator(&mut self, request: u32) -> Result<&mut ZoneIterator, Fault> {
        self.streams.iterator_mut(request).ok_or(Fault::Stale)
    }

    pub(super) fn monitor(&mut self) -> Result<&mut MonitorState, Fault> {
        self.streams.monitor_mut().ok_or(Fault::Stale)
    }

    pub(super) fn start_monitor(
        &mut self,
        open: impl FnOnce() -> Result<Monitor, Fault>,
    ) -> Result<(), Fault> {
        self.monitors.reserve(self.slot)?;
        self.streams.start_monitor(open)?;
        self.monitors.insert_reserved(self.slot);
        Ok(())
    }
}

impl Peer {
    pub(super) fn has_output(&self) -> bool {
        !self.output.is_empty() || self.io.queued_frames() != 0
    }

    pub(super) fn clear_output(&mut self) {
        self.output.clear();
        self.flights.clear();
    }

    pub(super) fn queue(
        &mut self,
        deadline: OutputDeadline<'_>,
        item: Item,
        limits: &Limits,
    ) -> Result<bool, Fault> {
        if self.output.len() >= limits.output_items {
            return Ok(false);
        }
        deadline.arm(limits.output_lifetime)?;
        self.output.push_back(item);
        Ok(true)
    }

    pub(super) fn prepare(
        &mut self,
        deadline: OutputDeadline<'_>,
        core: &Core,
        limits: &Limits,
        now: u64,
    ) -> Result<OutputProgress, Error> {
        let p = self;
        if let Some(item) = p.output.front() {
            let response = item.response()?;
            let size = response.encoded_len()?;
            if size > limits.frame_bytes {
                return Err(Fault::TooLarge.into());
            }
            if !p.io.capacity(size, Class::Ordinary) {
                return Ok(OutputProgress::Idle);
            }
            let write = p.next_write.checked_add(1).ok_or(Fault::Overflow)?;
            p.io.send_queue().enqueue_encoded(
                size,
                Origin {
                    client: p.client.serial,
                    write,
                },
                Class::Ordinary,
                |bytes| response.encode(bytes),
            )?;
            p.flights.push_back(Flight {
                native: write,
                stream: None,
            });
            p.next_write = write;
            drop(p.output.pop_front());
            return Ok(OutputProgress::Queued {
                client: p.client.clone(),
                write,
            });
        }
        let mut offset = 0;
        while let Some((at, d)) = p.streams.turn(offset) {
            match d.prepare(core, now)? {
                StreamProgress::Prepared => {
                    let prepared = d.prepared().ok_or(Fault::Stale)?;
                    let w = prepared.write.clone();
                    let response = streams::response(prepared.item)?;
                    let size = response.encoded_len()?;
                    if size > limits.frame_bytes {
                        return Err(Fault::TooLarge.into());
                    }
                    deadline.arm(limits.output_lifetime)?;
                    if !p.io.capacity(size, Class::Ordinary) {
                        return Ok(OutputProgress::Idle);
                    }
                    d.can_queue(&w)?;
                    let write = p.next_write.checked_add(1).ok_or(Fault::Overflow)?;
                    let target = d.target();
                    p.io.send_queue().enqueue_encoded(
                        size,
                        Origin {
                            client: p.client.serial,
                            write,
                        },
                        Class::Ordinary,
                        |bytes| response.encode(bytes),
                    )?;
                    p.flights.push_back(Flight {
                        native: write,
                        stream: Some((target, w.clone())),
                    });
                    d.queued(&w)?;
                    p.next_write = write;
                    p.streams.advance(at);
                    return Ok(OutputProgress::Queued {
                        client: p.client.clone(),
                        write,
                    });
                }
                StreamProgress::Advanced => {
                    p.streams.advance(at);
                    return Ok(OutputProgress::Advanced);
                }
                StreamProgress::Stopped | StreamProgress::Finished => {
                    // A monitor stays installed until its physical peer closes.
                    if d.request().is_none() {
                        return Err(Fault::Conflict.into());
                    }
                    p.streams.retire(at);
                    return Ok(OutputProgress::Advanced);
                }
                _ => {}
            }
            offset += 1;
        }
        Ok(OutputProgress::Idle)
    }

    pub(super) fn settle_write(
        &mut self,
        deadline: OutputDeadline<'_>,
        actual: &WriteProgress<Origin>,
    ) -> Result<Option<Client>, Error> {
        if actual.origin.client != self.client.serial {
            return Err(Fault::Stale.into());
        }
        let front = self.flights.front().ok_or(Fault::Stale)?;
        if front.native != actual.origin.write {
            return Err(Fault::Stale.into());
        }
        if let Some((target, write)) = &front.stream {
            let owner = self.streams.by_target(*target).ok_or(Fault::Stale)?;
            owner.exposed(write)?;
            if actual.complete {
                owner.written(write)?;
            }
        }
        let completed = if actual.complete {
            drop(self.flights.pop_front());
            Some(self.client.clone())
        } else {
            None
        };
        if !self.has_output() && !self.streams.has_prepared() {
            deadline.settle();
        }
        Ok(completed)
    }
}

pub(super) struct Peers {
    rows: FramedSources<Peer>,
    waiting_for_writer: PackedSlotSet,
    writer_cursor: usize,
    retry_input: PackedSlotSet,
    monitors: PackedSlotSet,
}

impl Peers {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: FramedSources::new(limit)?,
            waiting_for_writer: PackedSlotSet::new(limit)?,
            writer_cursor: 0,
            retry_input: PackedSlotSet::new(limit)?,
            monitors: PackedSlotSet::new(limit)?,
        })
    }

    pub(super) fn attach(
        &mut self,
        connection: Connection,
        limits: &Limits,
        client: impl FnOnce(PackedSlot) -> Client,
    ) -> Result<Client, Fault> {
        let first = Instant::now()
            .checked_add(limits.first_input)
            .ok_or(Fault::Overflow)?;
        let slot = self.rows.insert(first, |slot| {
            self.waiting_for_writer.reserve(slot)?;
            self.retry_input.reserve(slot)?;
            let mut output = VecDeque::new();
            output
                .try_reserve_exact(limits.output_items)
                .map_err(|_| Fault::Capacity)?;
            let mut flights = VecDeque::new();
            flights
                .try_reserve_exact(limits.output_frames)
                .map_err(|_| Fault::Capacity)?;
            Ok(Peer {
                client: client(slot),
                io: Framed::new(connection, limits.framing())?,
                output,
                flights,
                streams: Streams::new(limits.iterators)?,
                next_write: 0,
                read_first: false,
            })
        })?;
        Ok(self.rows.get(slot).ok_or(Fault::Stale)?.client.clone())
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn last_slot(&self) -> Option<PackedSlot> {
        self.rows.last_slot()
    }

    pub(super) fn schedule(&self, slot: PackedSlot) {
        self.rows.schedule(slot);
    }

    pub(super) fn schedule_all(&self) {
        self.rows.schedule_all();
    }

    pub(super) fn wait_for_writer(&mut self, slot: PackedSlot) {
        self.waiting_for_writer.insert_reserved(slot);
    }

    pub(super) fn retry_input(&mut self, slot: PackedSlot) {
        self.retry_input.insert_reserved(slot);
    }

    pub(super) fn writer_waiting(&self, slot: PackedSlot) -> bool {
        self.waiting_for_writer.contains(slot)
    }

    pub(super) fn has_waiter(&self) -> bool {
        self.waiting_for_writer.first().is_some()
    }

    pub(super) fn next_waiter(&mut self) -> Option<PackedSlot> {
        self.waiting_for_writer
            .pop_rotating(&mut self.writer_cursor)
    }

    pub(super) fn resume_owner(&mut self, slot: PackedSlot) {
        self.waiting_for_writer.remove(slot);
        self.schedule(slot);
    }

    pub(super) fn begin(&mut self, owner: &Waker) -> bool {
        while let Some(slot) = self.retry_input.first() {
            self.retry_input.remove(slot);
            self.schedule(slot);
        }
        if let Some((deadline, slot)) = self.rows.first_deadline()
            && deadline <= Instant::now()
        {
            self.schedule(slot);
        }
        self.rows.begin(owner)
    }

    pub(super) fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        self.rows.next_ready()
    }

    pub(super) fn at(&self, position: usize) -> Option<(PackedSlot, &Peer)> {
        self.rows.at(position)
    }

    pub(super) fn find(&self, client: &Client) -> Option<PackedSlot> {
        (self.get(client.slot)?.client == *client).then_some(client.slot)
    }

    pub(super) fn input(&mut self, slot: PackedSlot) -> Result<Input<'_>, Fault> {
        let peer = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        Ok(Input {
            frame: peer.io.frame().ok_or(Fault::NotReady)?,
            client: &peer.client,
            streams: &mut peer.streams,
            monitors: &mut self.monitors,
            slot,
        })
    }

    pub(super) fn offer_to_monitors(
        &mut self,
        change: &Change,
        barrier: bool,
    ) -> Result<usize, Fault> {
        let mut remaining = 0;
        let mut next = self.monitors.first();
        while let Some(slot) = next {
            let monitor = self
                .rows
                .get_mut(slot)
                .and_then(|peer| peer.streams.monitor_mut())
                .ok_or(Fault::Stale)?;
            if monitor.begin_delivery(change, barrier)? {
                remaining += 1;
            }
            self.schedule(slot);
            next = self.monitors.first_from(slot.after());
        }
        Ok(remaining)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer> {
        self.rows.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Peer> {
        self.rows.get_mut(slot)
    }

    pub(super) fn expired(&self, slot: PackedSlot) -> bool {
        self.rows.expired(slot)
    }

    pub(super) fn received(
        &mut self,
        slot: PackedSlot,
        complete: bool,
        lifetime: Duration,
    ) -> Result<(), Fault> {
        self.rows.received(slot, complete, lifetime)
    }

    pub(super) fn release_input(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        if !self
            .rows
            .get_mut(slot)
            .ok_or(Fault::Stale)?
            .io
            .release_frame()
        {
            return Err(Fault::Stale);
        }
        self.rows.settled_input(slot)
    }

    pub(super) fn edit_output<Output>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Peer, OutputDeadline<'_>) -> Output,
    ) -> Option<Output> {
        self.rows.edit_output(slot, edit)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Peer> {
        let peer = self.rows.remove(slot)?;
        for members in [
            &mut self.monitors,
            &mut self.waiting_for_writer,
            &mut self.retry_input,
        ] {
            members.remove(slot);
            members.reclaim(self.rows.extent());
        }
        Some(peer)
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.rows.first_deadline().map(|(due, _)| due)
    }
}
