//! Bounded remote ACK records. Local callbacks refer to generations; UUIDs
//! refer only to spans on the original peer and job.
use super::{Coverage, Span};
use crate::slots::{self, Arena};
use alloc::vec::Vec;
use core::{num::NonZeroU64, ops::Range};
use gnunet_types::Error;

const MAX_ALIASES: usize = 4;
const DEFAULT_RTO: u64 = 4_000_000;
const MIN_RTO: u64 = 40_000;
const MAX_RTO: u64 = 60_000_000;

#[cfg(test)]
mod tests;

/// The acknowledged offsets are bounded by the complete 16-bit frame extent.
#[derive(Clone, Copy)]
struct FrameSpan {
    start: u16,
    end: u16,
}

impl FrameSpan {
    fn new(span: Span) -> Result<Self, Error> {
        if span.start > span.end {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            start: span.start.try_into().map_err(|_| Error::TooLarge)?,
            end: span.end.try_into().map_err(|_| Error::TooLarge)?,
        })
    }

    fn span(self) -> Span {
        Span {
            start: usize::from(self.start),
            end: usize::from(self.end),
        }
    }
}

#[derive(Clone, Copy)]
struct Alias {
    uuid: [u8; 16],
    span: FrameSpan,
}

struct Aliases {
    values: [Alias; MAX_ALIASES],
    next: u8,
    len: u8,
}

impl Aliases {
    fn new(first: Alias) -> Self {
        Self {
            values: [first; MAX_ALIASES],
            next: 1,
            len: 1,
        }
    }

    fn get(&self, index: usize) -> Option<&Alias> {
        self.values[..usize::from(self.len)].get(index)
    }

    fn next(&self) -> usize {
        usize::from(self.next)
    }

    fn push(&mut self, alias: Alias) {
        self.values[self.next()] = alias;
        self.next = ((self.next() + 1) % MAX_ALIASES) as u8;
        if usize::from(self.len) < MAX_ALIASES {
            self.len += 1;
        }
    }

    fn iter(&self) -> impl Iterator<Item = &Alias> {
        self.values[..usize::from(self.len)].iter()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct RecordId {
    slot: usize,
    serial: NonZeroU64,
}

#[derive(Clone, Copy)]
struct AliasIndex {
    suffix: u64,
    position: usize,
}

impl AliasIndex {
    fn new(slot: usize, index: usize, uuid: [u8; 16]) -> Self {
        // Book::new checks the full number of addressable aliases.
        Self {
            suffix: Self::suffix(uuid),
            position: slot * MAX_ALIASES + index,
        }
    }

    fn suffix(uuid: [u8; 16]) -> u64 {
        u128::from_be_bytes(uuid) as u64
    }

    fn slot(self) -> usize {
        self.position / MAX_ALIASES
    }

    fn index(self) -> usize {
        self.position % MAX_ALIASES
    }
}

struct Pending {
    serial: NonZeroU64,
    job: u64,
    peer: usize,
    span: FrameSpan,
    aliases: Aliases,
    local_mid: Option<[u8; 8]>,
    first_sent: u64,
    due: u64,
    sends: u32,
    whole: bool,
}

#[derive(Clone, Copy)]
pub(crate) struct Retry {
    record: RecordId,
    pub(crate) span: Span,
    pub(crate) uuid: Option<[u8; 16]>,
}

#[derive(Clone, Copy)]
pub(crate) struct Acknowledged {
    pub(crate) job: u64,
    pub(crate) span: Span,
    pub(crate) rtt: Option<u64>,
}

struct PeerCount {
    slot: usize,
    live: usize,
}

enum Operation {
    New {
        job: u64,
        peer: usize,
        job_index: usize,
        peer_index: Result<usize, usize>,
    },
    Retry,
}

enum AliasWrite {
    Retain,
    Insert {
        rank: usize,
        evict: Option<usize>,
        position: AliasIndex,
    },
}

/// An insertion preflight consumed before any other change to the ledger.
pub(crate) struct PreparedRecord {
    id: RecordId,
    operation: Operation,
    alias: Alias,
    write: AliasWrite,
}

impl PreparedRecord {
    pub(crate) const fn id(&self) -> RecordId {
        self.id
    }
}

/// Peer and job quotas prevent one blackholed destination from consuming all
/// records. UUID and job indexes point to one copy of each live record.
pub(crate) struct Book {
    rows: Arena<Pending>,
    by_job: Vec<usize>,
    by_uuid: Vec<AliasIndex>,
    peers: Vec<PeerCount>,
    maximum: usize,
    alias_limit: usize,
    per_peer: usize,
    per_job: usize,
    serial: u64,
}

impl Book {
    pub(crate) fn new(maximum: usize) -> Result<Self, Error> {
        let alias_limit = maximum.checked_mul(MAX_ALIASES).ok_or(Error::Capacity)?;
        slots::check_limit::<AliasIndex>(alias_limit)?;
        Ok(Self {
            rows: Arena::new(maximum)?,
            by_job: Vec::new(),
            by_uuid: Vec::new(),
            peers: Vec::new(),
            maximum,
            alias_limit,
            per_peer: maximum.div_ceil(2).min(32),
            per_job: maximum.div_ceil(4).min(8),
            serial: 0,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.rows.len()
    }

    fn jobs(&self, job: u64) -> Range<usize> {
        let start = self
            .by_job
            .partition_point(|&slot| self.rows.get(slot).is_some_and(|record| record.job < job));
        let count = self.by_job[start..]
            .iter()
            .take_while(|&&slot| self.rows.get(slot).is_some_and(|record| record.job == job))
            .count();
        start..start + count
    }

    fn peer_index(&self, peer: usize) -> Result<usize, usize> {
        self.peers.binary_search_by_key(&peer, |count| count.slot)
    }

    fn fresh_position(&self, job: u64, peer: usize) -> Option<(usize, Result<usize, usize>)> {
        if self.len() >= self.maximum {
            return None;
        }
        let peer = self.peer_index(peer);
        if peer.is_ok_and(|index| self.peers[index].live >= self.per_peer) {
            return None;
        }
        let jobs = self.jobs(job);
        (jobs.len() < self.per_job).then_some((jobs.end, peer))
    }

    pub(crate) fn room(&self, job: u64, peer: usize) -> bool {
        self.fresh_position(job, peer).is_some()
    }

    fn alias(&self, position: AliasIndex) -> Option<(&Pending, &Alias)> {
        let record = self.rows.get(position.slot())?;
        Some((record, record.aliases.get(position.index())?))
    }

    fn uuid_index(&self, uuid: [u8; 16]) -> Result<usize, usize> {
        let suffix = AliasIndex::suffix(uuid);
        self.by_uuid.binary_search_by(|entry| {
            // Most comparisons stay inside the compact index. Equal suffixes
            // still require the complete UUID, including when the peer differs.
            entry.suffix.cmp(&suffix).then_with(|| {
                self.alias(*entry)
                    .map(|(_, alias)| alias.uuid)
                    .cmp(&Some(uuid))
            })
        })
    }

    pub(crate) fn unique(&self, uuid: [u8; 16]) -> bool {
        self.uuid_index(uuid).is_err()
    }

    pub(crate) fn next(&self, job: u64, now: u64, coverage: &Coverage) -> Option<Retry> {
        // Each job's records appear in their original staging order.
        self.by_job[self.jobs(job)].iter().find_map(|&slot| {
            let record = self.rows.get(slot)?;
            if record.local_mid.is_some() || record.due == u64::MAX || now < record.due {
                return None;
            }
            Some(Retry {
                record: RecordId {
                    slot,
                    serial: record.serial,
                },
                span: coverage.gap(record.span.span())?,
                uuid: record
                    .whole
                    .then(|| record.aliases.get(0).map(|alias| alias.uuid))
                    .flatten(),
            })
        })
    }

    pub(crate) fn prepare(
        &mut self,
        retry: Option<Retry>,
        job: u64,
        peer: usize,
        uuid: [u8; 16],
        span: Span,
    ) -> Result<PreparedRecord, Error> {
        let alias = Alias {
            uuid,
            span: FrameSpan::new(span)?,
        };
        let uuid_index = self.uuid_index(uuid);
        let (id, operation, write) = if let Some(retry) = retry {
            let id = retry.record;
            let record = self
                .rows
                .get(id.slot)
                .filter(|r| r.serial == id.serial && r.job == job && r.peer == peer)
                .ok_or(Error::Stale)?;
            let write = match uuid_index {
                Ok(index) if self.by_uuid[index].slot() == id.slot => AliasWrite::Retain,
                Ok(_) => return Err(Error::Conflict),
                Err(rank) => {
                    let index = record.aliases.next();
                    let evict = record
                        .aliases
                        .get(index)
                        .map(|alias| self.uuid_index(alias.uuid).map_err(|_| Error::Conflict))
                        .transpose()?;
                    if evict.is_none() {
                        slots::reserve_vec(&mut self.by_uuid, self.alias_limit)?;
                    }
                    AliasWrite::Insert {
                        rank,
                        evict,
                        position: AliasIndex::new(id.slot, index, uuid),
                    }
                }
            };
            (id, Operation::Retry, write)
        } else {
            let (job_index, peer_index) =
                self.fresh_position(job, peer).ok_or(Error::WouldBlock)?;
            let rank = uuid_index.err().ok_or(Error::Conflict)?;
            let serial = self
                .serial
                .checked_add(1)
                .and_then(NonZeroU64::new)
                .ok_or(Error::Overflow)?;
            self.rows.reserve(self.maximum)?;
            slots::reserve_vec(&mut self.by_job, self.maximum)?;
            slots::reserve_vec(&mut self.by_uuid, self.alias_limit)?;
            if peer_index.is_err() {
                slots::reserve_vec(&mut self.peers, self.maximum)?;
            }
            let id = RecordId {
                slot: self.rows.next_slot(),
                serial,
            };
            (
                id,
                Operation::New {
                    job,
                    peer,
                    job_index,
                    peer_index,
                },
                AliasWrite::Insert {
                    rank,
                    evict: None,
                    position: AliasIndex::new(id.slot, 0, uuid),
                },
            )
        };
        Ok(PreparedRecord {
            id,
            operation,
            alias,
            write,
        })
    }

    pub(crate) fn commit(
        &mut self,
        prepared: PreparedRecord,
        mid: [u8; 8],
        now: u64,
        rtt: u64,
        whole: bool,
    ) -> Result<(), Error> {
        let PreparedRecord {
            id,
            operation,
            alias,
            write,
        } = prepared;
        match operation {
            Operation::New {
                job,
                peer,
                job_index,
                peer_index,
            } => {
                if self.serial.checked_add(1) != Some(id.serial.get())
                    || self.rows.next_slot() != id.slot
                {
                    return Err(Error::Stale);
                }
                let slot = self.rows.insert(Pending {
                    serial: id.serial,
                    job,
                    peer,
                    span: alias.span,
                    aliases: Aliases::new(alias),
                    local_mid: Some(mid),
                    first_sent: now,
                    due: retry_due(now, rtt, 1),
                    sends: 1,
                    whole,
                });
                self.serial = id.serial.get();
                self.by_job.insert(job_index, slot);
                match peer_index {
                    Ok(index) => self.peers[index].live += 1,
                    Err(index) => self.peers.insert(
                        index,
                        PeerCount {
                            slot: peer,
                            live: 1,
                        },
                    ),
                }
            }
            Operation::Retry => {
                let record = self
                    .rows
                    .get_mut(id.slot)
                    .filter(|r| r.serial == id.serial)
                    .ok_or(Error::Stale)?;
                if matches!(write, AliasWrite::Insert { .. }) {
                    record.aliases.push(alias);
                }
                record.local_mid = Some(mid);
                record.sends = record.sends.saturating_add(1);
                record.due = retry_due(now, rtt, record.sends);
                record.whole &= whole;
            }
        }
        if let AliasWrite::Insert {
            rank,
            evict,
            position,
        } = write
        {
            let rank = if let Some(evict) = evict {
                self.by_uuid.remove(evict);
                rank - usize::from(evict < rank)
            } else {
                rank
            };
            self.by_uuid.insert(rank, position);
        }
        Ok(())
    }

    pub(crate) fn local_done(&mut self, id: RecordId, mid: [u8; 8]) {
        if let Some(record) = self.rows.get_mut(id.slot)
            && record.serial == id.serial
            && record.local_mid == Some(mid)
        {
            record.local_mid = None;
        }
    }

    pub(crate) fn acknowledged(
        &self,
        peer: usize,
        uuid: [u8; 16],
        delay: u64,
        now: u64,
    ) -> Option<Acknowledged> {
        let (record, alias) = self.alias(self.by_uuid[self.uuid_index(uuid).ok()?])?;
        if record.peer != peer {
            return None;
        }
        Some(Acknowledged {
            job: record.job,
            span: alias.span.span(),
            // After any retry, the ACK cannot identify the send it measured.
            rtt: if record.sends == 1 && now >= record.first_sent {
                Some((now - record.first_sent).saturating_sub(delay))
            } else {
                None
            },
        })
    }

    pub(crate) fn settled(&mut self, job: u64, coverage: &Coverage, confirmed: Span, now: u64) {
        for index in self.jobs(job).rev() {
            let Some(record) = self.rows.get_mut(self.by_job[index]) else {
                continue;
            };
            let span = record.span.span();
            if coverage.gap(span).is_none() {
                self.remove(index);
            } else if span.start <= confirmed.start && span.end >= confirmed.end {
                record.due = record.due.min(now);
            }
        }
        self.release_idle_storage();
    }

    pub(crate) fn remove_job(&mut self, job: u64) {
        for index in self.jobs(job).rev() {
            self.remove(index);
        }
        self.release_idle_storage();
    }

    fn remove(&mut self, index: usize) {
        let slot = self.by_job.remove(index);
        if let Some(record) = self.rows.get(slot) {
            // Unlink aliases while their UUIDs are still accessible to searches.
            for alias in record.aliases.iter() {
                if let Ok(rank) = self.uuid_index(alias.uuid) {
                    self.by_uuid.remove(rank);
                }
            }
            if let Ok(index) = self.peer_index(record.peer) {
                let quota = &mut self.peers[index];
                quota.live -= 1;
                if quota.live == 0 {
                    self.peers.remove(index);
                }
            }
        }
        let _record = self.rows.remove(slot);
    }

    fn release_idle_storage(&mut self) {
        if self.by_job.is_empty() {
            let keep = self.per_peer;
            self.rows.release_idle_storage(keep);
            if self.by_job.capacity() > keep {
                slots::release_empty(&mut self.by_job);
            }
            if self.by_uuid.capacity() > keep * MAX_ALIASES {
                slots::release_empty(&mut self.by_uuid);
            }
            if self.peers.capacity() > keep {
                slots::release_empty(&mut self.peers);
            }
        }
    }
}

fn retry_due(now: u64, rtt: u64, sends: u32) -> u64 {
    let base = if rtt == 0 {
        DEFAULT_RTO
    } else {
        rtt.saturating_mul(4).max(MIN_RTO)
    };
    let delay = base
        .saturating_mul(1u64 << sends.saturating_sub(1).min(16))
        .min(MAX_RTO);
    now.saturating_add(delay)
}
