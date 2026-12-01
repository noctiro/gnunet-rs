//! Packed channel ownership, reserved NAT tuples and flow scheduling.
mod deadlines;

use super::{
    ChannelAf, Closed, Effect, Flow, Receipt, Route, Stamp, TcpState,
    dns::{DnsJob, DnsJobs, DnsSlot},
    processing::Batch,
    retirement::{Quarantine, Wake},
};
use crate::{Address, policy::Tuple};
use alloc::{rc::Rc, vec::Vec};
use core::num::NonZeroU64;
use deadlines::Deadlines;
use gnunet_resources::{
    PackedSlot, PackedSlotSet, PackedSlots, reclaim_sparse, try_reserve_bounded,
};
use gnunet_types::{Error, MonoInstant};

pub(super) struct Record {
    rank: u32,
    pub(super) serial: NonZeroU64,
    pub(super) source: NonZeroU64,
    pub(super) peer: [u8; 32],
    pub(super) route: Route,
    pub(super) af: ChannelAf,
    tuple: Option<Tuple>,
    pub(super) last: u64,
    pub(super) idle: u64,
    pub(super) closing: bool,
    pub(super) close_issued: bool,
    pub(super) peer_closed: bool,
    pub(super) receipt: Option<Receipt>,
    pub(super) batch: Option<Batch>,
    pub(super) writes: usize,
    dns: Option<DnsSlot>,
    pub(super) tcp: TcpState,
    pub(super) syn_end: Option<u32>,
    pub(super) failure: Option<Error>,
    pub(super) quarantine: Quarantine,
    pub(super) reported: bool,
}

impl Record {
    pub(super) fn new(
        serial: NonZeroU64,
        source: NonZeroU64,
        peer: [u8; 32],
        route: Route,
        af: ChannelAf,
        last: u64,
        idle: u64,
    ) -> Self {
        Self {
            rank: 0,
            serial,
            source,
            peer,
            route,
            af,
            tuple: None,
            last,
            idle,
            closing: false,
            close_issued: false,
            peer_closed: false,
            receipt: None,
            batch: None,
            writes: 0,
            dns: None,
            tcp: TcpState::default(),
            syn_end: None,
            failure: None,
            quarantine: Quarantine::Draining,
            reported: false,
        }
    }

    pub(super) fn handle(&self, slot: PackedSlot, owner: &Rc<Stamp>) -> Flow {
        Flow {
            owner: owner.clone(),
            serial: self.serial,
            slot,
        }
    }

    pub(super) const fn tuple(&self) -> Option<Tuple> {
        self.tuple
    }

    pub(super) const fn has_dns(&self) -> bool {
        self.dns.is_some()
    }

    pub(super) fn start_dns(
        &mut self,
        jobs: &mut DnsJobs,
        packet: &[u8],
        serial: NonZeroU64,
        draws: u16,
        entropy: &mut impl super::Entropy,
    ) -> Result<(), Error> {
        if self.closing {
            return Err(Error::Closed);
        }
        if self.has_dns() {
            return Err(Error::WouldBlock);
        }
        self.dns = Some(jobs.start(packet, serial, draws, entropy)?);
        Ok(())
    }

    pub(super) fn dns<'jobs>(&self, jobs: &'jobs DnsJobs) -> Option<&'jobs DnsJob> {
        jobs.get(self.dns?)
    }

    pub(super) fn dns_mut<'jobs>(&self, jobs: &'jobs mut DnsJobs) -> Option<&'jobs mut DnsJob> {
        jobs.get_mut(self.dns?)
    }

    pub(super) fn retire_dns(&mut self, jobs: &mut DnsJobs) -> Option<DnsJob> {
        let job = jobs.remove(self.dns.take()?);
        debug_assert!(job.is_some(), "a flow's DNS slot must be live");
        job
    }

    fn finish_edit(&mut self, was_closing: bool, jobs: &mut DnsJobs, sample: Option<u64>) {
        if !was_closing
            && self.closing
            && let Some(slot) = self.dns
            && !jobs.cancel(slot)
        {
            self.dns = None;
        }
        self.note_settlement(sample);
    }
}

pub(super) struct Flows {
    rows: PackedSlots<Record>,
    // Exact tuple ordering; the key resides only in its flow row.
    tuples: Vec<PackedSlot>,
    deadlines: Deadlines,
    signals: Signals,
    dns: DnsJobs,
    sample: Option<u64>,
}

struct Signals {
    effects: PackedSlotSet,
    closed: PackedSlotSet,
}

impl Signals {
    fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            effects: PackedSlotSet::new(limit)?,
            closed: PackedSlotSet::new(limit)?,
        })
    }

    fn reserve(&mut self, slot: PackedSlot) -> Result<(), Error> {
        self.effects.reserve(slot)?;
        self.closed.reserve(slot)
    }

    fn sync(&mut self, slot: PackedSlot, record: &Record, dns: &DnsJobs) {
        if record.ready(dns).is_some() {
            self.effects.insert_reserved(slot);
        } else {
            self.effects.remove(slot);
        }
        if record.closed_ready() {
            self.closed.insert_reserved(slot);
        } else {
            self.closed.remove(slot);
        }
    }

    fn remove(&mut self, slot: PackedSlot) {
        self.effects.remove(slot);
        self.closed.remove(slot);
    }

    fn reclaim(&mut self, extent: usize) {
        self.effects.reclaim(extent);
        self.closed.reclaim(extent);
    }
}

pub(super) struct Expiry {
    pub(super) needs_output_cleanup: bool,
    pub(super) result: Result<(), Error>,
}

fn tuple_key(tuple: &Tuple) -> (u8, u16, u16, &Address, &Address) {
    (
        tuple.protocol.number(),
        tuple.local.port,
        tuple.remote.port,
        &tuple.local.address,
        &tuple.remote.address,
    )
}

impl Flows {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            tuples: Vec::new(),
            deadlines: Deadlines::default(),
            signals: Signals::new(limit)?,
            dns: DnsJobs::new(limit)?,
            sample: None,
        })
    }

    pub(super) fn insert(&mut self, record: Record) -> Result<PackedSlot, Error> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        self.deadlines.reserve(limit)?;
        self.signals.reserve(entry.slot())?;
        self.signals.sync(entry.slot(), &record, &self.dns);
        let slot = entry.insert(record);
        self.deadlines.insert(&mut self.rows, slot);
        Ok(slot)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Record> {
        self.rows.get(slot)
    }

    pub(super) fn dns(&self, slot: PackedSlot) -> Option<&DnsJob> {
        self.rows.get(slot)?.dns(&self.dns)
    }

    /// Socket admission changes neither effect readiness nor the deadline.
    pub(super) fn admit_dns(&mut self, slot: PackedSlot, serial: NonZeroU64) -> Result<(), Error> {
        self.rows
            .get(slot)
            .and_then(|r| r.dns_mut(&mut self.dns))
            .filter(|job| job.serial == serial)
            .ok_or(Error::Stale)?
            .admit()
    }

    /// Observe a clock sample without moving any already scheduled wake.
    pub(super) fn observe(&mut self, now: MonoInstant) -> Result<u64, Error> {
        if self.sample.is_some_and(|old| now.0 < old) {
            return Err(Error::TimeUncertain);
        }
        self.sample = Some(now.0);
        Ok(now.0)
    }

    pub(super) fn last_sample(&self) -> Option<u64> {
        self.sample
    }

    /// Commit a record edit and refresh its scheduling indexes.
    pub(super) fn edit<R>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Record) -> R,
    ) -> Option<R> {
        self.edit_dns(slot, |record, _| edit(record))
    }

    pub(super) fn edit_dns<R>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Record, &mut DnsJobs) -> R,
    ) -> Option<R> {
        let r = self.rows.get_mut(slot)?;
        let old = r.wake().map(Wake::at);
        let was_closing = r.closing;
        let value = edit(r, &mut self.dns);
        r.finish_edit(was_closing, &mut self.dns, self.sample);
        self.signals.sync(slot, r, &self.dns);
        if r.wake().map(Wake::at) != old {
            let rank = r.rank as usize;
            self.deadlines.update(&mut self.rows, rank);
        }
        Some(value)
    }

    /// Source and device loss can change many rows at once.
    pub(super) fn edit_all(&mut self, mut edit: impl FnMut(&mut Record)) {
        for (slot, r) in self.rows.iter_mut() {
            let was_closing = r.closing;
            edit(r);
            r.finish_edit(was_closing, &mut self.dns, self.sample);
            self.signals.sync(slot, r, &self.dns);
        }
        self.deadlines.rebuild(&mut self.rows);
    }

    /// Issuing an effect changes its delivery state, but not its wake.
    pub(super) fn take_effect(&mut self, owner: &Rc<Stamp>) -> Option<Effect<'_>> {
        let slot = self.signals.effects.first()?;
        let record = self.rows.get_mut(slot)?;
        let kind = record.take_ready(&mut self.dns)?;
        self.signals.sync(slot, record, &self.dns);
        record.describe_effect(kind, slot, owner, &self.dns)
    }

    pub(super) fn take_closed(&mut self, owner: &Rc<Stamp>) -> Option<Closed> {
        let slot = self.signals.closed.first()?;
        self.edit(slot, |r| {
            r.reported = true;
            Closed {
                flow: r.handle(slot, owner),
                failure: r.failure,
            }
        })
    }

    pub(super) fn next_deadline(&self) -> Option<u64> {
        self.deadlines.first(&self.rows).map(|(_, wake)| wake.at())
    }

    /// Expire only due flows. Retired tuples leave the directory before this
    /// returns, even if a later flow cannot compute its quarantine boundary.
    pub(super) fn expire(&mut self, now: u64, quarantine: u64) -> Expiry {
        let mut needs_output_cleanup = false;
        let mut retired = false;
        let result = loop {
            let Some((slot, wake)) = self.deadlines.first(&self.rows) else {
                break Ok(());
            };
            if wake.at() > now {
                break Ok(());
            }
            match wake {
                Wake::Active(_) => {
                    let writes = self.edit(slot, |r| {
                        r.request_close(Some(Error::Deadline));
                        r.writes
                    });
                    needs_output_cleanup |= writes.is_some_and(|n| n != 0);
                }
                Wake::StartQuarantine(_) => {
                    let Some(until) = now.checked_add(quarantine) else {
                        break Err(Error::Overflow);
                    };
                    self.edit(slot, |r| {
                        r.receipt = None;
                        r.quarantine = Quarantine::Until(until);
                    });
                }
                Wake::EndQuarantine(_) => {
                    self.signals.remove(slot);
                    self.deadlines.remove_first(&mut self.rows);
                    let removed = self.rows.remove_retaining_initial_capacity(slot);
                    debug_assert!(removed.is_some_and(|record| !record.has_dns()));
                    retired = true;
                }
            }
        };
        if retired {
            // The sweep reserves no slots, so remove all old tuple entries once.
            self.tuples.retain(|&slot| self.rows.get(slot).is_some());
            self.rows.reclaim_sparse_capacity();
            self.deadlines.reclaim();
            self.signals.reclaim(self.rows.extent());
            reclaim_sparse(&mut self.tuples);
        }
        Expiry {
            needs_output_cleanup,
            result,
        }
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &Record> {
        self.rows.values()
    }

    pub(super) fn ordered(&self) -> impl Iterator<Item = (PackedSlot, &Record)> {
        self.rows.ordered_from(0)
    }

    fn tuple_position(&self, tuple: Tuple) -> Result<usize, usize> {
        self.tuples
            .binary_search_by_key(&Some(tuple_key(&tuple)), |&slot| {
                self.rows
                    .get(slot)
                    .and_then(|r| r.tuple.as_ref())
                    .map(tuple_key)
            })
    }

    pub(super) fn lookup_tuple(&self, tuple: Tuple) -> Option<PackedSlot> {
        self.tuple_position(tuple)
            .ok()
            .map(|position| self.tuples[position])
    }

    /// Charge a queued write. A first TUN write also reserves its tuple until
    /// actual flow reuse.
    pub(super) fn queue_write(
        &mut self,
        flow: &Flow,
        tuple: Option<Tuple>,
    ) -> Result<NonZeroU64, Error> {
        let r = self
            .get(flow.slot)
            .filter(|r| r.serial == flow.serial)
            .ok_or(Error::Stale)?;
        if r.closing {
            return Err(Error::Closed);
        }
        let insertion = if let Some(tuple) = tuple {
            match r.tuple() {
                Some(current) if current == tuple => None,
                Some(_) => return Err(Error::Conflict),
                None => {
                    let at = self.tuple_position(tuple).err().ok_or(Error::Conflict)?;
                    try_reserve_bounded(&mut self.tuples, self.rows.limit(), 1)?;
                    Some((at, tuple))
                }
            }
        } else {
            None
        };
        // Adding a write on an active record leaves its deadline unchanged.
        let r = self.rows.get_mut(flow.slot).ok_or(Error::Stale)?;
        if let Some((at, tuple)) = insertion {
            r.tuple = Some(tuple);
            self.tuples.insert(at, flow.slot);
        }
        r.writes += 1;
        Ok(r.source)
    }
}
