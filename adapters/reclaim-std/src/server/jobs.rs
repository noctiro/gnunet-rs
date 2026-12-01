//! Stable job identities and indexes for lifecycle work, deadlines, and dispatch.

use super::{ClientId, End, Fault, Instant, Iteration, Job, Request};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlotSet, PackedSlots};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Tag {
    pub(super) slot: PackedSlot,
    pub(super) serial: u64,
}

enum Kind {
    Mutation,
    Consume,
    Iteration { kind: Iteration, stopped: bool },
}

pub(super) struct Entry {
    pub(super) tag: Tag,
    pub(super) client: Option<ClientId>,
    pub(super) rid: u32,
    pub(super) job: Job,
    pub(super) hard: Instant,
    pub(super) output_until: Option<Instant>,
    kind: Kind,
    lane: Option<Lane>,
}

impl Entry {
    pub(super) fn serializes_writes(&self) -> bool {
        matches!(self.kind, Kind::Mutation)
    }

    pub(super) fn stopped(&self) -> bool {
        matches!(self.kind, Kind::Iteration { stopped: true, .. })
    }

    pub(super) fn control(&mut self, request: Request<'_>) -> Result<(), Fault> {
        let Kind::Iteration { kind, stopped } = &mut self.kind else {
            return Err(Fault::Conflict);
        };
        match request {
            Request::IterateNext {
                kind: requested, ..
            } if requested == *kind => self.job.grant_next(),
            Request::IterateStop {
                kind: requested, ..
            } if requested == *kind => {
                *stopped = true;
                self.job.cancel();
                Ok(())
            }
            _ => Err(Fault::Conflict),
        }
    }

    pub(super) fn close_reason(&self) -> Option<End> {
        if self.stopped() || self.job.response().is_some() {
            return None;
        }
        self.job.status().end.filter(|end| *end != End::Complete)
    }

    fn logical_due(&self) -> Option<u64> {
        self.job.status().end.is_none().then(|| self.job.deadline())
    }

    fn native_due(&self) -> Option<Instant> {
        let hard = self.job.status().end.is_none().then_some(self.hard);
        hard.into_iter().chain(self.output_until).min()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    Ready,
    Writer,
    Scan,
    Store,
    Lookup,
}

const LANES: [Lane; 5] = [
    Lane::Ready,
    Lane::Writer,
    Lane::Scan,
    Lane::Store,
    Lane::Lookup,
];

pub(super) struct Availability {
    pub(super) writer: bool,
    pub(super) scan: bool,
    pub(super) store: bool,
    pub(super) lookup: bool,
}

impl Availability {
    fn allows(&self, lane: Lane) -> bool {
        match lane {
            Lane::Ready => true,
            Lane::Writer => self.writer,
            Lane::Scan => self.scan,
            Lane::Store => self.store,
            Lane::Lookup => self.lookup,
        }
    }
}

pub(super) struct Jobs {
    rows: PackedSlots<Entry>,
    logical: PackedSlotHeap,
    native: PackedSlotHeap,
    dirty: PackedSlotSet,
    lanes: [PackedSlotSet; LANES.len()],
    cursor: usize,
    serial: u64,
}

impl Jobs {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            logical: PackedSlotHeap::default(),
            native: PackedSlotHeap::default(),
            dirty: PackedSlotSet::new(limit)?,
            lanes: [
                PackedSlotSet::new(limit)?,
                PackedSlotSet::new(limit)?,
                PackedSlotSet::new(limit)?,
                PackedSlotSet::new(limit)?,
                PackedSlotSet::new(limit)?,
            ],
            cursor: 0,
            serial: 0,
        })
    }

    pub(super) fn insert(
        &mut self,
        client: ClientId,
        request: Request<'_>,
        hard: Instant,
        start: impl FnOnce() -> Result<Job, Fault>,
    ) -> Result<Tag, Fault> {
        let serial = self.serial.checked_add(1).ok_or(Fault::Overflow)?;
        let limit = self.rows.limit();
        let row = self.rows.reserve_entry_with_floor(1)?;
        let slot = row.slot();
        self.logical.reserve(slot, limit)?;
        self.native.reserve(slot, limit)?;
        self.dirty.reserve(slot)?;
        for lane in &mut self.lanes {
            lane.reserve(slot)?;
        }
        let tag = Tag { slot, serial };
        let job = start()?;
        let kind = match request {
            Request::IterateStart { kind, .. } => Kind::Iteration {
                kind,
                stopped: false,
            },
            Request::ConsumeTicket { .. } => Kind::Consume,
            _ => Kind::Mutation,
        };
        row.insert(Entry {
            tag,
            client: Some(client),
            rid: request.request_id(),
            job,
            hard,
            output_until: None,
            kind,
            lane: None,
        });
        self.serial = serial;
        self.logical.attach(slot);
        self.native.attach(slot);
        self.dirty.insert_reserved(slot);
        Ok(tag)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn last(&self) -> Option<Tag> {
        Some(self.rows.get(self.rows.last_slot()?)?.tag)
    }

    pub(super) fn entry(&self, tag: Tag) -> Option<&Entry> {
        self.rows.get(tag.slot).filter(|entry| entry.tag == tag)
    }

    /// Borrow for a semantic state change. Reconciliation reads the job after
    /// the original provider owner has published its corresponding transition.
    pub(super) fn edit(&mut self, tag: Tag) -> Option<&mut Entry> {
        let entry = self
            .rows
            .get_mut(tag.slot)
            .filter(|entry| entry.tag == tag)?;
        self.dirty.insert_reserved(tag.slot);
        Some(entry)
    }

    /// Borrow without a new dispatch turn for an unchanged deadline or a
    /// positive-byte receipt. A whole output write uses `edit` instead.
    pub(super) fn state_mut(&mut self, tag: Tag) -> Option<&mut Entry> {
        self.rows.get_mut(tag.slot).filter(|entry| entry.tag == tag)
    }

    pub(super) fn take_dirty(&mut self) -> Option<Tag> {
        let slot = self.dirty.first()?;
        self.dirty.remove(slot);
        Some(self.rows.get(slot)?.tag)
    }

    pub(super) fn reindex_deadlines(&mut self, tag: Tag) {
        self.logical
            .update(&self.rows, tag.slot, Entry::logical_due);
        self.native.update(&self.rows, tag.slot, Entry::native_due);
    }

    pub(super) fn native_due(&self) -> Option<(Instant, Tag)> {
        let (due, slot) = self.native.first(&self.rows, Entry::native_due)?;
        Some((due, self.rows.get(slot)?.tag))
    }

    pub(super) fn logical_due(&self) -> Option<(u64, Tag)> {
        let (due, slot) = self.logical.first(&self.rows, Entry::logical_due)?;
        Some((due, self.rows.get(slot)?.tag))
    }

    pub(super) fn route(&mut self, tag: Tag, lane: Option<Lane>) -> Result<(), Fault> {
        let entry = self
            .rows
            .get_mut(tag.slot)
            .filter(|entry| entry.tag == tag)
            .ok_or(Fault::StaleGeneration)?;
        if entry.lane != lane {
            if let Some(old) = entry.lane {
                self.lanes[old as usize].remove(tag.slot);
            }
            if let Some(next) = lane {
                self.lanes[next as usize].insert_reserved(tag.slot);
            }
            entry.lane = lane;
        }
        Ok(())
    }

    /// One circular slot order across ready lanes. Jobs blocked by an occupied
    /// provider or writer are not visited again until that owner can take work.
    pub(super) fn next_ready(&mut self, availability: Availability) -> Option<Tag> {
        let cursor = self.cursor;
        let slot = LANES
            .into_iter()
            .filter(|lane| availability.allows(*lane))
            .filter_map(|lane| {
                let waiting = &self.lanes[lane as usize];
                waiting.first_from(cursor).or_else(|| waiting.first())
            })
            .min_by_key(|slot| (slot.offset() < cursor, *slot))?;
        let entry = self.rows.get_mut(slot)?;
        self.lanes[entry.lane.take()? as usize].remove(slot);
        self.cursor = slot.after();
        Some(entry.tag)
    }

    pub(super) fn remove(&mut self, tag: Tag) -> Option<Entry> {
        self.entry(tag)?;
        // Retain only one vacant row when drained to reuse it across RPCs.
        let entry = self.rows.remove_retaining_capacity(tag.slot, 1)?;
        self.rows.reclaim_sparse_capacity_above(1);
        self.logical
            .remove(&self.rows, tag.slot, Entry::logical_due);
        self.native.remove(&self.rows, tag.slot, Entry::native_due);
        let extent = self.rows.extent();
        self.dirty.remove(tag.slot);
        self.dirty.reclaim(extent);
        if let Some(lane) = entry.lane {
            self.lanes[lane as usize].remove(tag.slot);
        }
        for lane in &mut self.lanes {
            lane.reclaim(extent);
        }
        if self.rows.is_empty() {
            self.cursor = 0;
        }
        Some(entry)
    }
}
