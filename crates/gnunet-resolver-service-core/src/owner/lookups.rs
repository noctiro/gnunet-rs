//! Caller-owned lookup slots indexed by deadline and by creation order.

use super::{Active, ClientId, LookupId, LookupSource};
use crate::storage::BoundedStorage;
use core::num::NonZeroU32;
use gnunet_client::resolver::WireId;
use gnunet_types::{Error, GenerationalId, MonoInstant};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Index(NonZeroU32);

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

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Links {
    previous: Option<Index>,
    next: Option<Index>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Order {
    first: Option<Index>,
    last: Option<Index>,
}

impl Order {
    fn join(
        &mut self,
        slots: &mut [LookupSlot],
        previous: Option<Index>,
        next: Option<Index>,
        links: impl Fn(&mut LookupSlot) -> &mut Links,
    ) {
        if let Some(previous) = previous {
            links(&mut slots[previous.offset()]).next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            links(&mut slots[next.offset()]).previous = previous;
        } else {
            self.last = previous;
        }
    }

    fn insert(
        &mut self,
        slots: &mut [LookupSlot],
        index: Index,
        gap: Links,
        links: impl Fn(&mut LookupSlot) -> &mut Links,
    ) {
        self.join(slots, gap.previous, Some(index), &links);
        self.join(slots, Some(index), gap.next, links);
    }

    fn remove(
        &mut self,
        slots: &mut [LookupSlot],
        index: Index,
        links: impl Fn(&mut LookupSlot) -> &mut Links,
    ) {
        let gap = *links(&mut slots[index.offset()]);
        self.join(slots, gap.previous, gap.next, links);
    }
}

/// Caller-owned metadata for one lookup, without inline names or DNS packets.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LookupSlot {
    generation: u32,
    // Vacant slots reuse the deadline list's forward link for the free list.
    deadline: Links,
    creation: Links,
    value: Option<Active>,
}

impl LookupSlot {
    /// Vacant metadata for safe caller initialization.
    pub const EMPTY: Self = Self {
        generation: 0,
        deadline: Links {
            previous: None,
            next: None,
        },
        creation: Links {
            previous: None,
            next: None,
        },
        value: None,
    };

    fn deadline_links(&mut self) -> &mut Links {
        &mut self.deadline
    }

    fn creation_links(&mut self) -> &mut Links {
        &mut self.creation
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct Schedule {
    deadlines: Order,
    creation: Order,
    free: Option<Index>,
    issued: u32,
    count: u32,
}

pub(super) struct Lookups<'a> {
    slots: BoundedStorage<'a, LookupSlot>,
    schedule: Schedule,
}

impl PartialEq for Lookups<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.capacity() == other.capacity()
            && self.schedule == other.schedule
            && self.issued() == other.issued()
    }
}

impl Eq for Lookups<'_> {}

impl<'a> Lookups<'a> {
    pub(super) fn new(slots: BoundedStorage<'a, LookupSlot>) -> Result<Self, Error> {
        slots.validate_capacity()?;
        let capacity = slots.capacity();
        if capacity == 0 || u32::try_from(capacity).is_err() {
            return Err(Error::Capacity);
        }
        Ok(Self {
            slots,
            schedule: Schedule::default(),
        })
    }

    pub(super) fn reset(&mut self) {
        self.schedule = Schedule::default();
    }

    pub(super) fn capacity(&self) -> usize {
        self.slots.capacity()
    }

    pub(super) const fn len(&self) -> usize {
        self.schedule.count as usize
    }

    fn issued(&self) -> &[LookupSlot] {
        &self.slots.as_slice()[..self.schedule.issued as usize]
    }

    fn issued_mut(&mut self) -> &mut [LookupSlot] {
        &mut self.slots.as_mut_slice()[..self.schedule.issued as usize]
    }

    pub(super) fn copy_from(&mut self, other: &Self) -> Result<(), Error> {
        let issued = other.issued();
        self.slots.prepare(issued.len(), LookupSlot::EMPTY)?;
        self.slots.as_mut_slice()[..issued.len()].copy_from_slice(issued);
        self.schedule = other.schedule;
        Ok(())
    }

    pub(super) fn get(&self, id: GenerationalId) -> Result<&Active, Error> {
        self.issued()
            .get(id.index as usize)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.value.as_ref())
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn source_mut(&mut self, id: GenerationalId) -> Result<&mut LookupSource, Error> {
        self.issued_mut()
            .get_mut(id.index as usize)
            .filter(|slot| slot.generation == id.generation)
            .and_then(|slot| slot.value.as_mut())
            .map(|active| &mut active.source)
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (GenerationalId, &Active)> {
        self.issued().iter().enumerate().filter_map(|(i, slot)| {
            let active = slot.value.as_ref()?;
            Some((
                GenerationalId {
                    index: i as u32,
                    generation: slot.generation,
                },
                active,
            ))
        })
    }

    fn created_from(
        &self,
        start: Option<Index>,
        next: impl Fn(Links) -> Option<Index> + Clone,
    ) -> impl Iterator<Item = (GenerationalId, &Active)> + Clone {
        let slots = self.issued();
        core::iter::successors(start, move |&index| next(slots[index.offset()].creation))
            .filter_map(move |index| {
                let slot = &slots[index.offset()];
                Some((
                    GenerationalId {
                        index: index.raw(),
                        generation: slot.generation,
                    },
                    slot.value.as_ref()?,
                ))
            })
    }

    pub(super) fn oldest_first(&self) -> impl Iterator<Item = (GenerationalId, &Active)> {
        self.created_from(self.schedule.creation.first, |links| links.next)
    }

    pub(super) fn newest_first(&self) -> impl Iterator<Item = (GenerationalId, &Active)> + Clone {
        self.created_from(self.schedule.creation.last, |links| links.previous)
    }

    pub(super) fn sources_mut(&mut self) -> impl Iterator<Item = &mut LookupSource> {
        self.issued_mut()
            .iter_mut()
            .filter_map(|slot| slot.value.as_mut().map(|active| &mut active.source))
    }

    pub(super) fn next_deadline(&self) -> Option<MonoInstant> {
        let first = self.schedule.deadlines.first?;
        self.slots.as_slice()[first.offset()]
            .value
            .as_ref()
            .map(|active| active.deadline)
    }

    pub(super) fn reserve(
        &mut self,
        deadline: MonoInstant,
    ) -> Result<ReservedLookup<'_, 'a>, Error> {
        let (index, generation, next_free) = if let Some(index) = self.schedule.free {
            let slot = &self.slots.as_slice()[index.offset()];
            (index, slot.generation, slot.deadline.next)
        } else {
            let issued = self.schedule.issued as usize;
            if issued == self.capacity() {
                return Err(Error::Capacity);
            }
            let index = Index::new(self.schedule.issued).ok_or(Error::Capacity)?;
            if issued >= self.slots.as_slice().len() {
                self.slots.prepare(issued + 1, LookupSlot::EMPTY)?;
            }
            (index, 0, None)
        };
        // New deadlines normally follow the tail. If a caller submits an older
        // sample, walk backwards only as far as its insertion point. Equal
        // deadlines append behind existing ones regardless of slot reuse.
        let mut links = Links {
            previous: self.schedule.deadlines.last,
            next: None,
        };
        let slots = self.slots.as_slice();
        while let Some(previous) = links.previous {
            let slot = &slots[previous.offset()];
            let active = slot.value.as_ref().ok_or(Error::Malformed)?;
            if active.deadline <= deadline {
                break;
            }
            links = Links {
                previous: slot.deadline.previous,
                next: Some(previous),
            };
        }
        Ok(ReservedLookup {
            table: self,
            index,
            generation,
            next_free,
            links,
            deadline,
        })
    }

    pub(super) fn reserve_due(&mut self, now: MonoInstant) -> Option<ReservedRetirement<'_, 'a>> {
        let index = self.schedule.deadlines.first?;
        let active = *self.slots.as_slice()[index.offset()]
            .value
            .as_ref()
            .filter(|active| active.deadline <= now)?;
        Some(ReservedRetirement {
            table: self,
            index,
            active,
        })
    }

    pub(super) fn reserve_retirement(
        &mut self,
        id: GenerationalId,
    ) -> Result<ReservedRetirement<'_, 'a>, Error> {
        let active = *self.get(id)?;
        let index = Index::new(id.index).ok_or(Error::StaleGeneration)?;
        Ok(ReservedRetirement {
            table: self,
            index,
            active,
        })
    }

    pub(super) fn retire_client(&mut self, client: ClientId) {
        let mut next = self.schedule.creation.last;
        while let Some(index) = next {
            let slot = &self.slots.as_slice()[index.offset()];
            next = slot.creation.previous;
            if slot
                .value
                .as_ref()
                .is_some_and(|active| active.client == client)
            {
                self.retire_index(index);
            }
        }
    }

    fn retire_index(&mut self, index: Index) {
        let slots = self.slots.as_mut_slice();
        self.schedule
            .deadlines
            .remove(slots, index, LookupSlot::deadline_links);
        self.schedule
            .creation
            .remove(slots, index, LookupSlot::creation_links);
        let generation = slots[index.offset()].generation;
        let mut vacant = LookupSlot {
            generation,
            ..LookupSlot::EMPTY
        };
        if let Some(generation) = generation.checked_add(1) {
            vacant.generation = generation;
            vacant.deadline.next = self.schedule.free.replace(index);
        }
        slots[index.offset()] = vacant;
        self.schedule.count -= 1;
    }
}

pub(super) struct ReservedLookup<'table, 'storage> {
    table: &'table mut Lookups<'storage>,
    index: Index,
    generation: u32,
    next_free: Option<Index>,
    links: Links,
    deadline: MonoInstant,
}

impl ReservedLookup<'_, '_> {
    pub(super) fn publish(self, client: ClientId, wire: WireId, source: LookupSource) -> LookupId {
        let table = self.table;
        let newest = table.schedule.creation.last;
        let slots = table.slots.as_mut_slice();
        slots[self.index.offset()] = LookupSlot {
            generation: self.generation,
            deadline: Links::default(),
            creation: Links::default(),
            value: Some(Active {
                client,
                wire,
                source,
                deadline: self.deadline,
            }),
        };
        table
            .schedule
            .deadlines
            .insert(slots, self.index, self.links, LookupSlot::deadline_links);
        table.schedule.creation.insert(
            slots,
            self.index,
            Links {
                previous: newest,
                next: None,
            },
            LookupSlot::creation_links,
        );
        table.schedule.issued += u32::from(table.schedule.free.is_none());
        table.schedule.free = self.next_free;
        table.schedule.count += 1;
        LookupId {
            scope: client.scope,
            id: GenerationalId {
                index: self.index.raw(),
                generation: self.generation,
            },
        }
    }
}

pub(super) struct ReservedRetirement<'table, 'storage> {
    table: &'table mut Lookups<'storage>,
    index: Index,
    active: Active,
}

impl ReservedRetirement<'_, '_> {
    pub(super) fn id(&self) -> GenerationalId {
        GenerationalId {
            index: self.index.raw(),
            generation: self.table.slots.as_slice()[self.index.offset()].generation,
        }
    }

    pub(super) const fn active(&self) -> &Active {
        &self.active
    }

    pub(super) fn publish(self) -> Active {
        self.table.retire_index(self.index);
        self.active
    }
}
