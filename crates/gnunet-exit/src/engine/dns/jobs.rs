//! Live DNS payloads, external request state, and reserved transaction IDs.

use crate::nat::Entropy;
use alloc::vec::Vec;
use core::num::NonZeroU64;
use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::Error;

#[derive(Clone, Copy)]
pub(in crate::engine) struct JobSlot(PackedSlot);

#[derive(Clone, Copy)]
enum Transfer {
    Prepared,
    Issued,
    Admitted,
    Written,
}

enum Cancellation {
    Pending,
    Issued,
}

pub(in crate::engine) struct Job {
    pub(in crate::engine) serial: NonZeroU64,
    query: Vec<u8>,
    original: [u8; 2],
    wire: u16,
    transfer: Transfer,
    cancellation: Option<Cancellation>,
}

impl Job {
    pub(in crate::engine) fn query(&self) -> &[u8] {
        &self.query
    }

    pub(in crate::engine) const fn original_id(&self) -> [u8; 2] {
        self.original
    }

    pub(in crate::engine) fn matches_wire_id(&self, packet: &[u8]) -> bool {
        packet.starts_with(&self.wire.to_be_bytes())
    }

    pub(in crate::engine) const fn query_ready(&self) -> bool {
        matches!(self.transfer, Transfer::Prepared)
    }

    pub(in crate::engine) const fn cancel_ready(&self) -> bool {
        matches!(self.cancellation, Some(Cancellation::Pending))
    }

    pub(in crate::engine) const fn cancelling(&self) -> bool {
        self.cancellation.is_some()
    }

    pub(in crate::engine) const fn was_written(&self) -> bool {
        matches!(self.transfer, Transfer::Written)
    }

    pub(in crate::engine) fn issue_query(&mut self) {
        debug_assert!(self.query_ready());
        self.transfer = Transfer::Issued;
    }

    pub(in crate::engine) fn issue_cancel(&mut self) {
        debug_assert!(self.cancel_ready());
        self.cancellation = Some(Cancellation::Issued);
    }

    pub(in crate::engine) fn admit(&mut self) -> Result<(), Error> {
        if !matches!(self.transfer, Transfer::Issued) || self.cancelling() {
            return Err(Error::Stale);
        }
        self.transfer = Transfer::Admitted;
        Ok(())
    }

    pub(in crate::engine) fn written(&mut self) -> Result<(), Error> {
        if !matches!(self.transfer, Transfer::Admitted) {
            return Err(Error::Stale);
        }
        self.transfer = Transfer::Written;
        Ok(())
    }
}

pub(in crate::engine) struct Jobs {
    rows: PackedSlots<Job>,
    ids: Vec<u16>,
}

impl Jobs {
    pub(in crate::engine) fn new(flow_limit: usize) -> Result<Self, Error> {
        let id_capacity = usize::from(u16::MAX).saturating_add(1);
        Ok(Self {
            rows: PackedSlots::new(flow_limit.min(id_capacity))?,
            ids: Vec::new(),
        })
    }

    pub(in crate::engine) fn start(
        &mut self,
        packet: &[u8],
        serial: NonZeroU64,
        draws: u16,
        entropy: &mut impl Entropy,
    ) -> Result<JobSlot, Error> {
        if self.rows.is_full() {
            return Err(Error::Capacity);
        }
        let original = *packet.first_chunk().ok_or(Error::Malformed)?;
        let (wire, at) = self.choose_id(draws, entropy)?;
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        try_reserve_bounded(&mut self.ids, limit, 1)?;
        let mut query = Vec::new();
        query
            .try_reserve_exact(packet.len())
            .map_err(|_| Error::Capacity)?;
        query.extend_from_slice(packet);
        query[..2].copy_from_slice(&wire.to_be_bytes());

        self.ids.insert(at, wire);
        Ok(JobSlot(entry.insert(Job {
            serial,
            query,
            original,
            wire,
            transfer: Transfer::Prepared,
            cancellation: None,
        })))
    }

    fn choose_id(&self, draws: u16, entropy: &mut impl Entropy) -> Result<(u16, usize), Error> {
        for _ in 0..draws {
            let mut bytes = [0; 2];
            entropy.fill(&mut bytes)?;
            let id = u16::from_be_bytes(bytes);
            if let Err(at) = self.ids.binary_search(&id) {
                return Ok((id, at));
            }
        }
        Err(Error::Capacity)
    }

    pub(in crate::engine) fn get(&self, slot: JobSlot) -> Option<&Job> {
        self.rows.get(slot.0)
    }

    pub(in crate::engine) fn get_mut(&mut self, slot: JobSlot) -> Option<&mut Job> {
        self.rows.get_mut(slot.0)
    }

    /// An issued request holds its ID until the external port settles it.
    /// Returns whether the slot still has debt.
    pub(in crate::engine) fn cancel(&mut self, slot: JobSlot) -> bool {
        let Some(job) = self.get_mut(slot) else {
            debug_assert!(false, "a flow's DNS slot must be live");
            return false;
        };
        if job.query_ready() {
            drop(self.remove(slot));
            return false;
        }
        job.cancellation.get_or_insert(Cancellation::Pending);
        true
    }

    pub(in crate::engine) fn remove(&mut self, slot: JobSlot) -> Option<Job> {
        let job = self.rows.remove_retaining_initial_capacity(slot.0)?;
        if let Ok(at) = self.ids.binary_search(&job.wire) {
            self.ids.remove(at);
        } else {
            debug_assert!(false, "a live DNS job must hold its wire ID");
        }
        if !self.rows.is_empty() {
            self.rows.reclaim_sparse_capacity();
        }
        reclaim_sparse(&mut self.ids);
        Some(job)
    }
}
