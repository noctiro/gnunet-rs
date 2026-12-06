//! Physical NAMESTORE clients, monitor membership and native I/O deadlines.

use super::{
    Client, Core, Error, Fault, Item, Limits,
    streams::{self, MonitorState, Streams, Target},
};
use gnunet_namestore::{Change, Monitor, StreamProgress, Write, ZoneIterator};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlotSet, PackedSlots};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Class, Framed, WriteProgress},
};
use std::{collections::VecDeque, time::Duration};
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
        deadline: &mut OutputDeadline,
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
        deadline: &mut OutputDeadline,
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
        deadline: &mut OutputDeadline,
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
            *deadline = OutputDeadline::default();
        }
        Ok(completed)
    }
}

fn deadline_after(lifetime: Duration) -> Result<Instant, Fault> {
    Instant::now().checked_add(lifetime).ok_or(Fault::Overflow)
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
struct InputDeadlines {
    first: Option<Instant>,
    frame: Option<Instant>,
}

impl InputDeadlines {
    fn received(&mut self, complete: bool, lifetime: Duration) -> Result<(), Fault> {
        if complete {
            self.first = None;
        }
        if self.frame.is_none() {
            self.frame = Some(deadline_after(lifetime)?);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) struct OutputDeadline(Option<Instant>);

impl OutputDeadline {
    fn arm(&mut self, lifetime: Duration) -> Result<(), Fault> {
        if self.0.is_none() {
            self.0 = Some(deadline_after(lifetime)?);
        }
        Ok(())
    }
}

struct Row {
    peer: Peer,
    input: InputDeadlines,
    output: OutputDeadline,
}

impl Row {
    fn deadline(&self) -> Option<Instant> {
        self.input
            .first
            .into_iter()
            .chain(self.input.frame)
            .chain(self.output.0)
            .min()
    }
}

pub(super) struct Peers {
    rows: PackedSlots<Row>,
    deadlines: PackedSlotHeap,
    monitors: PackedSlotSet,
}

impl Peers {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            deadlines: PackedSlotHeap::default(),
            monitors: PackedSlotSet::new(limit)?,
        })
    }

    pub(super) fn attach(
        &mut self,
        client: Client,
        connection: Connection,
        limits: &Limits,
    ) -> Result<(), Fault> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        self.deadlines.reserve(slot, limit)?;
        let mut output = VecDeque::new();
        output
            .try_reserve_exact(limits.output_items)
            .map_err(|_| Fault::Capacity)?;
        let mut flights = VecDeque::new();
        flights
            .try_reserve_exact(limits.output_frames)
            .map_err(|_| Fault::Capacity)?;
        let first = deadline_after(limits.first_input)?;
        let io = Framed::new(connection, limits.framing())?;
        entry.insert(Row {
            peer: Peer {
                client,
                io,
                output,
                flights,
                streams: Streams::new(limits.iterators)?,
                next_write: 0,
                read_first: false,
            },
            input: InputDeadlines {
                first: Some(first),
                frame: None,
            },
            output: OutputDeadline::default(),
        });
        self.deadlines.update(&self.rows, slot, Row::deadline);
        Ok(())
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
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

    pub(super) fn positions_from(&self, start: usize) -> impl Iterator<Item = usize> + use<> {
        self.rows.positions_from(start)
    }

    pub(super) fn at(&self, position: usize) -> Option<(PackedSlot, &Peer)> {
        self.rows.at(position).map(|(slot, row)| (slot, &row.peer))
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (PackedSlot, &Peer)> {
        self.rows.iter().map(|(slot, row)| (slot, &row.peer))
    }

    pub(super) fn input(&mut self, slot: PackedSlot) -> Result<Input<'_>, Fault> {
        let peer = &mut self.rows.get_mut(slot).ok_or(Fault::Stale)?.peer;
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
                .and_then(|row| row.peer.streams.monitor_mut())
                .ok_or(Fault::Stale)?;
            if monitor.begin_delivery(change, barrier)? {
                remaining += 1;
            }
            next = self.monitors.first_from(slot.after());
        }
        Ok(remaining)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer> {
        self.rows.get(slot).map(|row| &row.peer)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Peer> {
        self.rows.get_mut(slot).map(|row| &mut row.peer)
    }

    pub(super) fn timed(&self, slot: PackedSlot) -> Option<(&Peer, Option<Instant>)> {
        self.rows.get(slot).map(|row| (&row.peer, row.deadline()))
    }

    pub(super) fn received(
        &mut self,
        slot: PackedSlot,
        complete: bool,
        lifetime: Duration,
    ) -> Result<(), Fault> {
        let row = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        let before = row.input;
        let result = row.input.received(complete, lifetime);
        if row.input != before {
            self.deadlines.update(&self.rows, slot, Row::deadline);
        }
        result
    }

    pub(super) fn release_input(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        let row = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        if !row.peer.io.release_frame() {
            return Err(Fault::Stale);
        }
        row.input = InputDeadlines::default();
        self.deadlines.update(&self.rows, slot, Row::deadline);
        Ok(())
    }

    /// Compare only the output lifetime on send turns. Idle polls do not reindex.
    pub(super) fn edit_output<T>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Peer, &mut OutputDeadline) -> T,
    ) -> Option<T> {
        let row = self.rows.get_mut(slot)?;
        let before = row.output;
        let result = edit(&mut row.peer, &mut row.output);
        if row.output != before {
            self.deadlines.update(&self.rows, slot, Row::deadline);
        }
        Some(result)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Peer> {
        let row = self.rows.remove(slot)?;
        self.deadlines.remove(&self.rows, slot, Row::deadline);
        self.monitors.remove(slot);
        self.monitors.reclaim(self.rows.extent());
        Some(row.peer)
    }

    pub(super) fn next_deadline(&self) -> Option<Instant> {
        self.deadlines
            .first(&self.rows, Row::deadline)
            .map(|(due, _)| due)
    }
}
