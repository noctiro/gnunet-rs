//! Pending QUEUE_CREATE requests owned by the original communicator.

use super::{ClientId, PeerId, copy};
use crate::application::AddressAdmission;
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_resources::{reclaim_sparse_deque, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::{OwnedFrame, communicator::QueueCreate};

// Local retention policy, independent of the communicator's own timeouts.
const LIFETIME: u64 = 60_000_000;

#[derive(PartialEq, Eq)]
enum Phase {
    AwaitingResult,
    AwaitingQueue,
}

struct Attempt {
    owner: ClientId,
    serial: u32,
    peer: PeerId,
    address: Vec<u8>,
    expires: MonoInstant,
    phase: Phase,
}

pub(super) struct Candidate<'a> {
    pub(super) owner: ClientId,
    pub(super) peer: PeerId,
    pub(super) address: &'a [u8],
}

pub(super) struct Book {
    // Monotonic admission time and a fixed lifetime order both expiry and ID.
    rows: VecDeque<Attempt>,
    serial: u32,
    bytes: usize,
    max_rows: usize,
    max_bytes: usize,
}

impl Book {
    pub(super) fn new(max_rows: usize, max_bytes: usize) -> Result<Self, Error> {
        validate_array_capacity::<Attempt>(max_rows)?;
        Ok(Self {
            rows: VecDeque::new(),
            serial: 0,
            bytes: 0,
            max_rows,
            max_bytes,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) const fn bytes(&self) -> usize {
        self.bytes
    }

    pub(super) const fn issued(&self) -> u32 {
        self.serial
    }

    fn find(&self, owner: &ClientId, peer: PeerId, address: &[u8]) -> Option<usize> {
        self.rows
            .iter()
            .position(|row| &row.owner == owner && row.peer == peer && row.address == address)
    }

    pub(super) fn offer(
        &mut self,
        target: Candidate<'_>,
        now: MonoInstant,
        publish: Option<impl FnOnce(ClientId, OwnedFrame)>,
    ) -> Result<AddressAdmission, Error> {
        let Candidate {
            owner,
            peer,
            address,
        } = target;
        if self.find(&owner, peer, address).is_some() {
            return Ok(AddressAdmission::Existing);
        }
        if address.len() > self.max_bytes {
            return Ok(AddressAdmission::Declined(Error::Capacity));
        }
        let Some(publish) = publish.filter(|_| {
            self.rows.len() < self.max_rows && address.len() <= self.max_bytes - self.bytes
        }) else {
            return Ok(AddressAdmission::Deferred);
        };
        let Some(serial) = self.serial.checked_add(1) else {
            return Ok(AddressAdmission::Declined(Error::Overflow));
        };
        let command = QueueCreate::new(serial.to_be_bytes(), peer.0, address)?;
        let size = command.encoded_len();
        try_reserve_bounded_deque(&mut self.rows, self.max_rows, 1)?;
        let mut frame = Vec::new();
        frame.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        frame.resize(size, 0);
        command.encode(&mut frame)?;
        let retained = copy(address)?;
        let charge = retained.capacity();
        if charge > self.max_bytes {
            return Ok(AddressAdmission::Declined(Error::Capacity));
        }
        if charge > self.max_bytes - self.bytes {
            return Ok(AddressAdmission::Deferred);
        }

        publish(owner.clone(), OwnedFrame::new(frame));
        self.rows.push_back(Attempt {
            owner,
            serial,
            peer,
            address: retained,
            expires: MonoInstant(now.0.saturating_add(LIFETIME)),
            phase: Phase::AwaitingResult,
        });
        self.serial = serial;
        self.bytes += charge;
        Ok(AddressAdmission::Issued)
    }

    fn take(&mut self, index: usize) -> Option<Attempt> {
        let original = self.rows.remove(index)?;
        self.bytes -= original.address.capacity();
        reclaim_sparse_deque(&mut self.rows);
        Some(original)
    }

    pub(super) fn result(&mut self, owner: &ClientId, request_id: [u8; 4], success: bool) {
        let serial = u32::from_be_bytes(request_id);
        let Ok(index) = self.rows.binary_search_by_key(&serial, |row| row.serial) else {
            return;
        };
        let row = &mut self.rows[index];
        if &row.owner != owner || row.phase != Phase::AwaitingResult {
            return;
        }
        if success {
            row.phase = Phase::AwaitingQueue;
        } else {
            let _original = self.take(index);
        }
    }

    /// Transfer the address to an admitted setup, or copy an unsolicited one.
    pub(super) fn setup_address(
        &mut self,
        owner: &ClientId,
        peer: PeerId,
        address: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.find(owner, peer, address)
            .and_then(|index| self.take(index))
            .map_or_else(|| copy(address), |original| Ok(original.address))
    }

    pub(super) fn expire(&mut self, now: MonoInstant) {
        let mut removed = false;
        while let Some(original) = self.rows.pop_front_if(|row| row.expires <= now) {
            self.bytes -= original.address.capacity();
            removed = true;
        }
        if removed {
            reclaim_sparse_deque(&mut self.rows);
        }
    }

    pub(super) fn close(&mut self, owner: &ClientId) {
        let before = self.rows.len();
        self.rows.retain(|row| {
            if &row.owner != owner {
                return true;
            }
            self.bytes -= row.address.capacity();
            false
        });
        if self.rows.len() != before {
            reclaim_sparse_deque(&mut self.rows);
        }
    }
}
