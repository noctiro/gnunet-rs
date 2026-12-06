//! Intrusive work queues shared by borrowed and growing slot tables.

use super::{
    Client, ClientSlot, Error, Operation, OperationPhase, OperationSlot, Pending, Service,
    WritePhase,
};
use crate::slots::{Row, Slots};
use core::num::NonZeroU32;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Index(NonZeroU32);

impl Index {
    pub(super) fn new(offset: usize) -> Result<Self, Error> {
        u32::try_from(offset)
            .ok()
            .and_then(|offset| offset.checked_add(1))
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or(Error::Capacity)
    }

    pub(super) const fn offset(self) -> usize {
        self.0.get() as usize - 1
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct Links {
    previous: Option<Index>,
    pub(super) next: Option<Index>,
}

impl Links {
    pub(super) const fn new() -> Self {
        Self {
            previous: None,
            next: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct Queue {
    first: Option<Index>,
    last: Option<Index>,
}

impl Queue {
    const fn new() -> Self {
        Self {
            first: None,
            last: None,
        }
    }

    fn set<T: Row>(
        &mut self,
        index: Index,
        rows: &mut Slots<'_, T>,
        link: impl Fn(&mut T) -> &mut Links,
        ready: bool,
    ) -> Result<(), Error> {
        let row = link(rows.row_mut(index.offset())?);
        let present = row.previous.is_some() || self.first == Some(index);
        match (present, ready) {
            (false, true) => {
                row.previous = self.last;
                if let Some(last) = self.last {
                    link(rows.row_mut(last.offset())?).next = Some(index);
                } else {
                    self.first = Some(index);
                }
                self.last = Some(index);
            }
            (true, false) => {
                let Links { previous, next } = core::mem::take(row);
                if let Some(previous) = previous {
                    link(rows.row_mut(previous.offset())?).next = next;
                } else {
                    self.first = next;
                }
                if let Some(next) = next {
                    link(rows.row_mut(next.offset())?).previous = previous;
                } else {
                    self.last = previous;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn rotate<T: Row>(
        &mut self,
        index: Index,
        rows: &mut Slots<'_, T>,
        link: impl Fn(&mut T) -> &mut Links + Copy,
    ) -> Result<(), Error> {
        if self.last != Some(index) {
            self.set(index, rows, link, false)?;
            self.set(index, rows, link, true)?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Lane {
    Fault,
    Sync,
    Scan,
    Output,
}

#[derive(Debug)]
pub(super) struct Source {
    lane: Option<Lane>,
    link: Links,
    iterators: Queue,
    scans: Queue,
    pub(super) monitor: Option<Index>,
}

impl Source {
    pub(super) const fn new() -> Self {
        Self {
            lane: None,
            link: Links::new(),
            iterators: Queue::new(),
            scans: Queue::new(),
            monitor: None,
        }
    }
}

#[derive(Default)]
pub(super) struct Schedule {
    lanes: [Queue; 4],
    monitors: Queue,
}

impl Schedule {
    pub(super) fn first(&self, lane: Lane) -> Option<Index> {
        self.lanes[lane as usize].first
    }

    pub(super) fn first_monitor(&self) -> Option<Index> {
        self.monitors.first
    }
}

fn source_link<'a>(row: &'a mut ClientSlot<'_>) -> &'a mut Links {
    &mut row.schedule.link
}

fn scan_link<'a>(row: &'a mut OperationSlot<'_>) -> &'a mut Links {
    &mut row.scan_link
}

fn owner_link<'a>(row: &'a mut OperationSlot<'_>) -> &'a mut Links {
    &mut row.owner_link
}

impl<'id> Service<'id, '_, '_> {
    pub(super) fn set_lane(&mut self, client: usize, lane: Option<Lane>) -> Result<(), Error> {
        let index = Index::new(client)?;
        let previous = self.clients.row(client)?.schedule.lane;
        if previous == lane {
            return Ok(());
        }
        if let Some(previous) = previous {
            self.schedule.lanes[previous as usize].set(
                index,
                &mut self.clients,
                source_link,
                false,
            )?;
        }
        if let Some(lane) = lane {
            self.schedule.lanes[lane as usize].set(index, &mut self.clients, source_link, true)?;
        }
        self.clients.row_mut(client)?.schedule.lane = lane;
        Ok(())
    }

    pub(super) fn needs_sync(&self, row: &ClientSlot<'_>) -> bool {
        row.schedule.monitor.is_some_and(|slot| {
            self.operations
                .get(slot.offset())
                .and_then(|row| row.state)
                .is_some_and(|op| op.phase == OperationPhase::Sync)
        })
    }

    pub(super) fn update_source(&mut self, client: usize) -> Result<(), Error> {
        let row = self.clients.row(client)?;
        let lane = if row.fault.is_some() {
            Some(Lane::Fault)
        } else {
            match &row.pending {
                Pending::Idle => {
                    if self.needs_sync(row) {
                        Some(Lane::Sync)
                    } else if !row.monitor_queue.is_empty() {
                        self.promote_monitor(client)?;
                        Some(Lane::Output)
                    } else {
                        row.schedule.scans.first.map(|_| Lane::Scan)
                    }
                }
                Pending::Output(reply) if reply.phase == WritePhase::Prepared => Some(Lane::Output),
                _ => None,
            }
        };
        self.set_lane(client, lane)
    }

    pub(super) fn fault_source(&mut self, client: usize, reason: Error) -> Result<(), Error> {
        self.clients.row_mut(client)?.fault = Some(reason);
        self.update_source(client)
    }

    pub(super) fn register_operation(&mut self, index: usize) -> Result<(), Error> {
        let index = Index::new(index)?;
        let op = self
            .operations
            .row(index.offset())?
            .state
            .ok_or(Error::StaleGeneration)?;
        let owner = &mut self.clients.row_mut(op.client)?.schedule;
        if op.monitor {
            self.schedule
                .monitors
                .set(index, &mut self.operations, owner_link, true)?;
            owner.monitor = Some(index);
        } else {
            owner
                .iterators
                .set(index, &mut self.operations, owner_link, true)?;
        }
        self.update_scan(index.offset())
    }

    pub(super) fn update_scan(&mut self, slot: usize) -> Result<(), Error> {
        let op = self
            .operations
            .row(slot)?
            .state
            .ok_or(Error::StaleGeneration)?;
        self.clients.row_mut(op.client)?.schedule.scans.set(
            Index::new(slot)?,
            &mut self.operations,
            scan_link,
            op.wants_scan(),
        )?;
        self.update_source(op.client)
    }

    pub(super) fn retire_operation(&mut self, slot: Index) -> Result<(), Error> {
        let op = self
            .operations
            .row(slot.offset())?
            .state
            .ok_or(Error::StaleGeneration)?;
        let row = self.clients.row_mut(op.client)?;
        if matches!(row.pending, Pending::Scan(active) if active == slot) {
            row.pending = Pending::Idle;
        }
        let owner = &mut row.schedule;
        owner
            .scans
            .set(slot, &mut self.operations, scan_link, false)?;
        if op.monitor {
            self.schedule
                .monitors
                .set(slot, &mut self.operations, owner_link, false)?;
            owner.monitor = None;
        } else {
            owner
                .iterators
                .set(slot, &mut self.operations, owner_link, false)?;
        }
        self.operations.retire(slot.offset())?;
        self.update_source(op.client)
    }

    pub(super) fn retire_operations(&mut self, client: usize) -> Result<(), Error> {
        while let Some(slot) = self.clients.row(client)?.schedule.iterators.first {
            self.retire_operation(slot)?;
        }
        if let Some(slot) = self.clients.row(client)?.schedule.monitor {
            self.retire_operation(slot)?;
        }
        self.set_lane(client, None)
    }

    pub(super) fn iterator(&self, client: Client<'id>, rid: u32) -> Option<Index> {
        let mut next = self.clients.get(client.index)?.schedule.iterators.first;
        while let Some(slot) = next {
            let row = self.operations.get(slot.offset())?;
            if row.state.is_some_and(|op| op.rid == rid) {
                return Some(slot);
            }
            next = row.owner_link.next;
        }
        None
    }

    pub(super) fn choose_scan(
        &mut self,
        mut available: impl FnMut(Client<'id>) -> bool,
    ) -> Option<(Index, Operation)> {
        let mut next = self.schedule.first(Lane::Scan);
        while let Some(index) = next {
            let client = self.clients.get(index.offset())?;
            next = client.schedule.link.next;
            if available(self.client(index.offset(), client.generation)) {
                let slot = client.schedule.scans.first?;
                let op = self.operations.get(slot.offset())?.state?;
                self.schedule.lanes[Lane::Scan as usize]
                    .rotate(index, &mut self.clients, source_link)
                    .ok()?;
                self.clients
                    .get_mut(index.offset())?
                    .schedule
                    .scans
                    .rotate(slot, &mut self.operations, scan_link)
                    .ok()?;
                return Some((slot, op));
            }
        }
        None
    }
}
