//! Durability and query dependencies for the allocating resolver's witnesses.

use super::table::Probe;
use super::{Error, Evidence, Time, Witness};
use alloc::vec::Vec;
use gnunet_gnscrypto::{OpenedRecords, SignedFrame, VerifiedBlock};

mod format;

pub(crate) enum HistorySource<'a> {
    Volatile,
    Durable(Option<&'a [u8]>),
}

#[derive(Default)]
pub(crate) struct Dependencies {
    revision: u64,
    slots: Vec<usize>,
}

impl Dependencies {
    pub(crate) fn revision(&self) -> u64 {
        self.revision
    }
}

pub(crate) struct RefreshProof {
    index: usize,
    witness: Witness,
}

pub(crate) enum DependencyTarget<'a> {
    Query(&'a mut Dependencies),
    Refresh(&'a mut Option<RefreshProof>),
}

#[derive(Clone, Copy, Default)]
struct Retention {
    revision: u64,
    pins: usize,
}

enum Change {
    Retain,
    Observe,
}

struct Durability {
    retention: Vec<Retention>,
    current: u64,
    committed: u64,
    writing: Option<u64>,
}

impl Durability {
    fn new(capacity: usize) -> Result<Self, Error> {
        Ok(Self {
            retention: crate::records::filled(capacity, Retention::default())?,
            current: 0,
            committed: 0,
            writing: None,
        })
    }

    fn retain(
        &mut self,
        index: usize,
        change: Change,
        dependency: Option<&mut Dependencies>,
    ) -> Result<(), Error> {
        let slot = &mut self.retention[index];
        let new_revision = match change {
            Change::Retain => None,
            Change::Observe => Some(self.current.checked_add(1).ok_or(Error::Storage)?),
        };
        let revision = new_revision.unwrap_or(slot.revision);
        if let Some(dependency) = dependency {
            if !dependency.slots.contains(&index) {
                let pins = slot.pins.checked_add(1).ok_or(Error::Storage)?;
                dependency
                    .slots
                    .try_reserve(1)
                    .map_err(|_| Error::Storage)?;
                dependency.slots.push(index);
                slot.pins = pins;
            }
            dependency.revision = dependency.revision.max(revision);
        }
        if let Some(revision) = new_revision {
            self.current = revision;
            slot.revision = revision;
        }
        Ok(())
    }

    fn can_evict(&self, index: usize) -> bool {
        let slot = self.retention[index];
        slot.revision <= self.committed && slot.pins == 0
    }

    fn acknowledge(&mut self, revision: u64) -> Result<(), Error> {
        if self.writing != Some(revision) {
            return Err(Error::Conflict);
        }
        self.committed = revision;
        self.writing = None;
        Ok(())
    }
}

pub(crate) struct History {
    slots: Vec<Option<Witness>>,
    durability: Option<Durability>,
    dirty: bool,
}

impl History {
    pub(crate) fn new(capacity: usize, source: HistorySource<'_>) -> Result<Self, Error> {
        if capacity == 0 && matches!(source, HistorySource::Durable(_)) {
            return Err(Error::InvalidInput);
        }
        let mut slots = crate::records::filled(capacity, None)?;
        let durability = match source {
            HistorySource::Volatile => None,
            HistorySource::Durable(checkpoint) => {
                if let Some(body) = checkpoint {
                    format::decode(&mut slots, body)?;
                }
                Some(Durability::new(capacity)?)
            }
        };
        Ok(Self {
            slots,
            durability,
            dirty: false,
        })
    }

    pub(crate) fn byte_limit(capacity: usize) -> Result<usize, Error> {
        format::byte_limit(capacity)
    }

    pub(crate) fn dirty(&self) -> bool {
        self.dirty
    }

    pub(crate) fn revision(&self) -> u64 {
        self.durability.as_ref().map_or(0, |state| state.current)
    }

    pub(crate) fn acknowledge(&mut self, revision: u64) -> Result<(), Error> {
        self.durability
            .as_mut()
            .ok_or(Error::Unavailable)?
            .acknowledge(revision)
    }

    pub(crate) fn take_checkpoint(&mut self) -> Result<Option<Vec<u8>>, Error> {
        if !self.dirty {
            return Ok(None);
        }
        if self
            .durability
            .as_ref()
            .is_some_and(|state| state.writing.is_some())
        {
            return Err(Error::WouldBlock);
        }
        let bytes = format::encode(&self.slots)?;
        self.dirty = false;
        if let Some(state) = &mut self.durability {
            state.writing = Some(state.current);
        }
        Ok(Some(bytes))
    }

    pub(crate) fn open<'buf>(
        &mut self,
        block: &VerifiedBlock<'_>,
        time: Time,
        plain: &'buf mut [u8],
        target: DependencyTarget<'_>,
    ) -> Result<OpenedRecords<'buf>, Error> {
        let opening = super::evaluate(&self.slots, block, time, plain)?;
        let (index, update) = match opening.evidence {
            None => return opening.records.ok_or(Error::Timeout),
            Some(Evidence::Retained(index)) => (index, None),
            Some(Evidence::Observed { placement, witness }) => {
                let index = placement
                    .select(&self.slots, |index| {
                        self.durability
                            .as_ref()
                            .is_none_or(|state| state.can_evict(index))
                    })
                    .ok_or(Error::Storage)?;
                (index, Some(witness))
            }
        };
        if let Some(state) = &mut self.durability {
            let change = if update.is_some() {
                Change::Observe
            } else {
                Change::Retain
            };
            match target {
                DependencyTarget::Query(dependency) => {
                    state.retain(index, change, Some(dependency))?
                }
                DependencyTarget::Refresh(proof) => {
                    state.retain(index, change, None)?;
                    *proof = update
                        .as_ref()
                        .or(self.slots[index].as_ref())
                        .map(|witness| RefreshProof {
                            index,
                            witness: *witness,
                        });
                }
            }
        }
        if let Some(witness) = update {
            self.slots[index] = Some(witness);
            self.dirty = true;
        }
        opening.records.ok_or(Error::Timeout)
    }

    pub(crate) fn release(&mut self, dependency: &mut Dependencies) {
        if let Some(state) = &mut self.durability {
            for index in core::mem::take(&mut dependency.slots) {
                state.retention[index].pins -= 1;
            }
        }
    }

    pub(crate) fn cache_put_dependency(
        &self,
        frame: &SignedFrame,
        now: u64,
        proof: Option<&RefreshProof>,
    ) -> Result<u64, Error> {
        let index = self.cache_put_witness(frame, now, proof)?;
        Ok(self
            .durability
            .as_ref()
            .zip(index)
            .map_or(0, |(state, index)| state.retention[index].revision))
    }

    pub(crate) fn prepare_cache_put(
        &mut self,
        frame: &SignedFrame,
        now: u64,
        dependency: &mut Dependencies,
    ) -> Result<u64, Error> {
        let index = self.cache_put_witness(frame, now, None)?;
        if let (Some(state), Some(index)) = (&mut self.durability, index) {
            state.retain(index, Change::Retain, Some(dependency))?;
        }
        Ok(dependency.revision())
    }

    fn cache_put_witness(
        &self,
        frame: &SignedFrame,
        now: u64,
        proof: Option<&RefreshProof>,
    ) -> Result<Option<usize>, Error> {
        let expiration = frame.expiration();
        if expiration < now {
            return Err(Error::Timeout);
        }
        let Some(index) = Probe::find(&self.slots, frame.block(), expiration)?
            .and_then(|probe| probe.matched_index())
        else {
            return if proof.is_none() {
                Ok(None)
            } else {
                Err(Error::Storage)
            };
        };
        let witness = self.slots[index].as_ref().ok_or(Error::Storage)?;
        if expiration < witness.first_expired.get() {
            return Err(Error::Timeout);
        }
        if let Some(proof) = proof
            && (index != proof.index
                || witness.key() != proof.witness.key()
                || witness.first_expired < proof.witness.first_expired)
        {
            return Err(Error::Storage);
        }
        Ok(Some(index))
    }
}
