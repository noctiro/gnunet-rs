//! Client generations and reserved physical closes in caller-owned slots.

use core::num::NonZeroU32;
use gnunet_types::{Error, GenerationalId};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Index(NonZeroU32);

impl Index {
    fn new(index: u32) -> Option<Self> {
        NonZeroU32::MIN.checked_add(index).map(Self)
    }

    const fn raw(self) -> u32 {
        self.0.get() - 1
    }

    const fn offset(self) -> usize {
        self.raw() as usize
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Phase {
    Vacant,
    Active,
    Closing(Error),
    Retired,
}

/// Caller-owned client slot. An outstanding physical close reserves its own
/// slot independently of ordinary output capacity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientSlot {
    generation: u32,
    phase: Phase,
    previous: Option<Index>,
    // Vacant slots reuse the forward link for the free list.
    next: Option<Index>,
}

impl ClientSlot {
    /// Vacant metadata for safe caller initialization.
    pub const EMPTY: Self = Self {
        generation: 0,
        phase: Phase::Vacant,
        previous: None,
        next: None,
    };

    fn activate(&mut self, generation: u32) {
        *self = Self {
            generation,
            phase: Phase::Active,
            ..Self::EMPTY
        };
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Schedule {
    issued: u32,
    present: u32,
    closing: u32,
    vacant: Option<Index>,
    first_close: Option<Index>,
    last_close: Option<Index>,
}

pub(super) struct Clients<'a> {
    slots: &'a mut [ClientSlot],
    schedule: Schedule,
}

impl PartialEq for Clients<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.capacity() == other.capacity()
            && self.schedule == other.schedule
            && self.issued() == other.issued()
    }
}

impl Eq for Clients<'_> {}

impl<'a> Clients<'a> {
    pub(super) fn new(slots: &'a mut [ClientSlot]) -> Result<Self, Error> {
        if slots.is_empty() || u32::try_from(slots.len()).is_err() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            slots,
            schedule: Schedule::default(),
        })
    }

    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    fn issued(&self) -> &[ClientSlot] {
        &self.slots[..self.schedule.issued as usize]
    }

    pub(super) fn reset(&mut self) {
        self.schedule = Schedule::default();
    }

    pub(super) fn copy_from(&mut self, other: &Self) {
        let issued = other.issued();
        self.slots[..issued.len()].copy_from_slice(issued);
        self.schedule = other.schedule;
    }

    pub(super) fn connect(&mut self) -> Result<GenerationalId, Error> {
        let (index, generation) = if let Some(index) = self.schedule.vacant {
            let slot = &mut self.slots[index.offset()];
            debug_assert!(slot.phase == Phase::Vacant);
            let generation = slot.generation.checked_add(1).ok_or(Error::Capacity)?;
            self.schedule.vacant = slot.next;
            slot.activate(generation);
            (index, generation)
        } else {
            let index = Index::new(self.schedule.issued).ok_or(Error::Capacity)?;
            self.slots
                .get_mut(index.offset())
                .ok_or(Error::Capacity)?
                .activate(0);
            self.schedule.issued = index.0.get();
            (index, 0)
        };
        self.schedule.present += 1;
        Ok(GenerationalId {
            index: index.raw(),
            generation,
        })
    }

    fn find(&self, id: GenerationalId) -> Option<(Index, Phase)> {
        let index = Index::new(id.index)?;
        let slot = self.issued().get(index.offset())?;
        (slot.generation == id.generation).then_some((index, slot.phase))
    }

    pub(super) fn is_active(&self, id: GenerationalId) -> bool {
        self.find(id)
            .is_some_and(|(_, phase)| phase == Phase::Active)
    }

    pub(super) fn present(&self, id: GenerationalId) -> Option<Index> {
        let (index, phase) = self.find(id)?;
        matches!(phase, Phase::Active | Phase::Closing(_)).then_some(index)
    }

    pub(super) const fn present_count(&self) -> u32 {
        self.schedule.present
    }

    pub(super) const fn closing_count(&self) -> usize {
        self.schedule.closing as usize
    }

    pub(super) fn first_close(&self) -> Option<(GenerationalId, Error)> {
        let index = self.schedule.first_close?;
        let slot = &self.slots[index.offset()];
        let Phase::Closing(reason) = slot.phase else {
            debug_assert!(false, "a queued close owns its client slot");
            return None;
        };
        Some((
            GenerationalId {
                index: index.raw(),
                generation: slot.generation,
            },
            reason,
        ))
    }

    pub(super) fn retire(&mut self, index: Index, reason: Option<Error>) {
        let offset = index.offset();
        let phase = self.slots[offset].phase;
        debug_assert!(matches!(phase, Phase::Active | Phase::Closing(_)));
        if let Some(reason) = reason {
            if phase == Phase::Active {
                let previous = self.schedule.last_close;
                self.slots[offset].previous = previous;
                self.slots[offset].next = None;
                if let Some(previous) = previous {
                    self.slots[previous.offset()].next = Some(index);
                } else {
                    self.schedule.first_close = Some(index);
                }
                self.schedule.last_close = Some(index);
                self.schedule.closing += 1;
            }
            self.slots[offset].phase = Phase::Closing(reason);
            return;
        }

        if matches!(phase, Phase::Closing(_)) {
            let slot = &self.slots[offset];
            let (previous, next) = (slot.previous, slot.next);
            if let Some(previous) = previous {
                self.slots[previous.offset()].next = next;
            } else {
                self.schedule.first_close = next;
            }
            if let Some(next) = next {
                self.slots[next.offset()].previous = previous;
            } else {
                self.schedule.last_close = previous;
            }
            self.schedule.closing -= 1;
        }

        self.schedule.present -= 1;
        let slot = &mut self.slots[offset];
        slot.previous = None;
        if slot.generation == u32::MAX {
            slot.phase = Phase::Retired;
            slot.next = None;
        } else {
            slot.phase = Phase::Vacant;
            slot.next = self.schedule.vacant.replace(index);
        }
    }
}
