//! Address observations owned by one discovery provider.
use super::{
    CandidateView, Provenance,
    record::{IngestError, NativeAddress},
};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};
use gnunet_transport::PeerId;
use gnunet_transport_ipc_host::discovery::{DiscoveryCursor, Visit, VisitControl};
use gnunet_types::Error;
use std::{num::NonZeroUsize, ops::Range};

#[derive(Clone, Copy)]
struct Observation<'id> {
    expires: u64,
    provenance: Provenance<'id>,
}

struct Candidate<'id> {
    peer: PeerId,
    serial: u64,
    address: Vec<u8>,
    latest: Observation<'id>,
    hello: Option<Observation<'id>>,
}

impl<'id> Candidate<'id> {
    fn view(&self, observation: Observation<'id>) -> CandidateView<'_, 'id> {
        CandidateView {
            peer: self.peer,
            address: &self.address,
            expires: observation.expires,
            provenance: observation.provenance,
        }
    }
}

/// A shared record and byte budget, with rows ordered by peer and stable serial.
pub(super) struct Candidates<'id> {
    rows: Vec<Candidate<'id>>,
    max_records: usize,
    max_bytes: usize,
    bytes: usize,
    last_serial: u64,
    next_expiry: Option<u64>,
}

impl<'id> Candidates<'id> {
    pub(super) fn new(max_records: usize, max_bytes: usize) -> Result<Self, Error> {
        validate_array_capacity::<Candidate<'id>>(max_records)?;
        Ok(Self {
            rows: Vec::new(),
            max_records,
            max_bytes,
            bytes: 0,
            last_serial: 0,
            next_expiry: None,
        })
    }

    fn peer_range(&self, peer: PeerId) -> Range<usize> {
        let start = self.rows.partition_point(|entry| entry.peer < peer);
        let count = self.rows[start..].partition_point(|entry| entry.peer == peer);
        start..start + count
    }

    fn after(&self, peer: PeerId, cursor: DiscoveryCursor) -> Result<&[Candidate<'id>], Error> {
        let (serial, offset) = cursor.position();
        if offset != 0 {
            return Err(Error::InvalidInput);
        }
        let rows = &self.rows[self.peer_range(peer)];
        let start = rows.partition_point(|entry| entry.serial <= serial);
        Ok(&rows[start..])
    }

    pub(super) fn find(&self, peer: PeerId, address: &[u8]) -> Option<CandidateView<'_, 'id>> {
        self.rows[self.peer_range(peer)]
            .iter()
            .find(|entry| entry.address == address)
            .map(|entry| entry.view(entry.latest))
    }

    pub(super) fn insert(
        &mut self,
        peer: PeerId,
        address: NativeAddress<'_>,
        utc: u64,
        expires: u64,
        provenance: Provenance<'id>,
    ) -> Result<(), IngestError> {
        let range = self.peer_range(peer);
        let end = range.end;
        let latest = Observation {
            expires,
            provenance,
        };
        let hello = matches!(provenance, Provenance::Hello { .. }).then_some(latest);
        let rows = &mut self.rows[range];
        if let Some(index) = rows
            .iter()
            .position(|entry| address.matches(&entry.address))
        {
            let entry = &mut rows[index];
            let improved_hello =
                hello.filter(|hint| entry.hello.is_none_or(|old| hint.expires > old.expires));
            let improved_latest = expires > entry.latest.expires;
            let newly_eligible = expires > utc
                && (improved_latest && entry.latest.expires <= utc
                    || improved_hello.is_some()
                        && entry.hello.is_none_or(|old| old.expires <= utc));
            let serial = newly_eligible
                .then(|| self.last_serial.checked_add(1).ok_or(Error::Overflow))
                .transpose()?;
            if let Some(hello) = improved_hello {
                entry.hello = Some(hello);
            }
            if improved_latest {
                // An earlier expiry hint can only cause one extra sweep.
                entry.latest = latest;
            }
            if let Some(serial) = serial {
                // An older continuation may have skipped this row. Re-admit
                // its existing allocation only when eligibility changed.
                entry.serial = serial;
                rows[index..].rotate_left(1);
                self.last_serial = serial;
            }
            return Ok(());
        }
        if self.rows.len() == self.max_records || address.len() > self.max_bytes - self.bytes {
            return Err(IngestError::CacheFull);
        }
        let serial = self.last_serial.checked_add(1).ok_or(Error::Overflow)?;
        let mut body = Vec::new();
        body.try_reserve_exact(address.len())
            .map_err(|_| IngestError::Allocation)?;
        let bytes = self
            .bytes
            .checked_add(body.capacity())
            .filter(|&n| n <= self.max_bytes)
            .ok_or(IngestError::CacheFull)?;
        address.append_to(&mut body);
        // The row limit has already been checked, so only allocation can fail.
        try_reserve_bounded(&mut self.rows, self.max_records, 1)
            .map_err(|_| IngestError::Allocation)?;
        // A new serial follows all existing rows for this peer.
        self.rows.insert(
            end,
            Candidate {
                peer,
                serial,
                address: body,
                latest,
                hello,
            },
        );
        self.bytes = bytes;
        self.last_serial = serial;
        self.next_expiry = Some(self.next_expiry.map_or(expires, |old| old.min(expires)));
        Ok(())
    }

    pub(super) fn expire(&mut self, utc: u64) -> bool {
        if self.next_expiry.is_none_or(|earliest| earliest > utc) {
            return false;
        }
        let before = self.rows.len();
        let mut next_expiry = None::<u64>;
        self.rows.retain(|entry| {
            let expires = entry.latest.expires;
            if expires <= utc {
                self.bytes -= entry.address.capacity();
                false
            } else {
                next_expiry = Some(next_expiry.map_or(expires, |old| old.min(expires)));
                true
            }
        });
        self.next_expiry = next_expiry;
        let removed = self.rows.len() != before;
        if removed {
            self.reclaim_after_removal();
        }
        removed
    }

    pub(super) fn next_finite_expiry(&self) -> Option<u64> {
        self.next_expiry.filter(|&expiry| expiry != u64::MAX)
    }

    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        let range = self.peer_range(peer);
        if range.is_empty() {
            return;
        }
        for entry in self.rows.drain(range) {
            self.bytes -= entry.address.capacity();
        }
        self.reclaim_after_removal();
    }

    fn reclaim_after_removal(&mut self) {
        if self.rows.is_empty() {
            self.rows = Vec::new();
            self.next_expiry = None;
        } else {
            reclaim_sparse(&mut self.rows);
        }
    }

    pub(super) fn visit(
        &self,
        peer: PeerId,
        utc: u64,
        start: DiscoveryCursor,
        quantum: NonZeroUsize,
        visitor: &mut dyn FnMut(&[u8]) -> Result<VisitControl, Error>,
    ) -> Result<Visit, Error> {
        self.walk(peer, start, quantum, |entry| {
            if entry.latest.expires > utc {
                visitor(&entry.address)
            } else {
                Ok(VisitControl::Continue)
            }
        })
    }

    pub(super) fn visit_hello(
        &self,
        peer: PeerId,
        utc: u64,
        start: DiscoveryCursor,
        quantum: NonZeroUsize,
        visitor: &mut dyn FnMut(CandidateView<'_, 'id>) -> Result<VisitControl, Error>,
    ) -> Result<Visit, Error> {
        self.walk(peer, start, quantum, |entry| {
            if let Some(hint) = entry.hello.filter(|hint| hint.expires > utc) {
                visitor(entry.view(hint))
            } else {
                Ok(VisitControl::Continue)
            }
        })
    }

    fn walk(
        &self,
        peer: PeerId,
        mut cursor: DiscoveryCursor,
        quantum: NonZeroUsize,
        mut visit_row: impl FnMut(&Candidate<'id>) -> Result<VisitControl, Error>,
    ) -> Result<Visit, Error> {
        let rows = self.after(peer, cursor)?;
        for entry in rows.iter().take(quantum.get()) {
            if visit_row(entry)? == VisitControl::Pause {
                return Ok(Visit {
                    cursor,
                    finished: false,
                });
            }
            cursor = DiscoveryCursor::from_position(entry.serial, 0);
        }
        Ok(Visit {
            cursor,
            finished: rows.len() <= quantum.get(),
        })
    }
}

#[cfg(all(test, unix))]
mod tests;
