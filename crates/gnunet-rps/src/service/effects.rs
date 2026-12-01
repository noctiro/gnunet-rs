//! Own queued and admitted effects until cancellation or their real terminal event.

mod batch;
mod storage;

use super::{
    Action, Effect, EffectId, Group, GroupId, Instance, Peer, Retirement, add, bytes, reserve,
};
use alloc::vec::Vec;
use core::num::{NonZeroU32, NonZeroU64};
use gnunet_types::Error;

pub(super) use batch::Batch;
pub(super) use storage::Growth;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct Slot(NonZeroU32);

impl Slot {
    fn at(index: usize) -> Self {
        debug_assert!(index < u32::MAX as usize);
        Self(NonZeroU32::MIN.saturating_add(index as u32))
    }

    fn index(self) -> usize {
        self.0.get() as usize - 1
    }
}

#[derive(Clone, Copy, Default)]
struct Links {
    previous: Option<Slot>,
    next: Option<Slot>,
}

struct Row<'i> {
    effect: Option<Effect<'i>>,
    // The next link also chains vacant rows. Admitted rows have neither link.
    links: Links,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct Closing<'a> {
    group: NonZeroU64,
    peer: Option<&'a Peer>,
}

impl<'a> Closing<'a> {
    fn from_action(action: &'a Action<'_>) -> Option<Self> {
        match action {
            Action::ClosePeer { group, peer } => Some(Self {
                group: group.serial,
                peer: Some(peer),
            }),
            Action::ClosePort { group, .. } => Some(Self {
                group: group.serial,
                peer: None,
            }),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Backlog<'i> {
    rows: Vec<Row<'i>>,
    // Indexed original close actions, including those the host has admitted.
    closing: Vec<Slot>,
    last_retirement: u64,
    first: Option<Slot>,
    last: Option<Slot>,
    free: Option<Slot>,
    len: usize,
    payload_bytes: usize,
}

impl<'i> Backlog<'i> {
    pub(super) fn with_open_port(
        group: GroupId<'i>,
        hash: Group,
        serial: NonZeroU64,
    ) -> Result<Self, Error> {
        let mut queue = Self::default();
        reserve(&mut queue.rows, 1)?;
        queue.push(group.brand, serial, Action::OpenPort { group, hash });
        Ok(queue)
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn bytes(&self) -> Result<usize, Error> {
        add(
            add(bytes(&self.rows)?, bytes(&self.closing)?)?,
            self.payload_bytes,
        )
    }

    pub(super) fn first(&self) -> Option<&Effect<'i>> {
        self.effect_at(self.first?)
    }

    pub(super) fn closing(&self, group: GroupId<'_>, peer: &Peer) -> bool {
        let key = Closing {
            group: group.serial,
            peer: Some(peer),
        };
        self.closing
            .binary_search_by_key(&Some(key), |&slot| self.close_at(slot))
            .is_ok()
    }

    pub(super) fn group_closing(&self, group: GroupId<'_>) -> bool {
        self.closing
            .binary_search_by_key(&Some(group.serial), |&slot| {
                self.close_at(slot).map(|key| key.group)
            })
            .is_ok()
    }

    pub(super) const fn last_retirement(&self) -> u64 {
        self.last_retirement
    }

    pub(super) fn retirements_since(
        &self,
        after: u64,
    ) -> impl Iterator<Item = Retirement<'i>> + '_ {
        let slots = if self.last_retirement > after {
            &self.closing[..]
        } else {
            &[]
        };
        slots.iter().copied().filter_map(move |slot| {
            let effect = self.effect_at(slot)?;
            if effect.id.serial.get() <= after {
                return None;
            }
            match effect.action {
                Action::ClosePort { group, .. } => Some(Retirement::Group(group)),
                Action::ClosePeer { group, peer } => Some(Retirement::Peer { group, peer }),
                _ => None,
            }
        })
    }

    fn effect_at(&self, slot: Slot) -> Option<&Effect<'i>> {
        self.rows.get(slot.index())?.effect.as_ref()
    }

    fn original(&self, id: EffectId<'i>) -> Result<&Effect<'i>, Error> {
        self.effect_at(id.slot)
            .filter(|effect| effect.id == id)
            .ok_or(Error::StaleGeneration)
    }

    fn close_at(&self, slot: Slot) -> Option<Closing<'_>> {
        Closing::from_action(&self.effect_at(slot)?.action)
    }

    fn close_rank(&self, key: Closing<'_>, slot: Slot) -> Result<usize, usize> {
        self.closing
            .binary_search_by_key(&(Some(key), slot), |&entry| (self.close_at(entry), entry))
    }

    pub(super) fn append(&mut self, brand: &'i Instance, growth: Growth<'i>, batch: Batch<'i>) {
        growth.install(self);
        batch.publish(|serial, action| self.push(brand, serial, action));
        self.release_idle_storage();
    }

    fn push(&mut self, brand: &'i Instance, serial: NonZeroU64, action: Action<'i>) {
        self.payload_bytes += action.payload_bytes();
        let row = |slot| Row {
            effect: Some(Effect {
                id: EffectId {
                    brand,
                    serial,
                    slot,
                },
                action,
                admitted: false,
            }),
            links: Links {
                previous: self.last,
                next: None,
            },
        };
        let slot = if let Some(slot) = self.free {
            let vacant = &mut self.rows[slot.index()];
            self.free = vacant.links.next;
            *vacant = row(slot);
            slot
        } else {
            debug_assert!(self.rows.len() < self.rows.capacity());
            let slot = Slot::at(self.rows.len());
            self.rows.push(row(slot));
            slot
        };
        if let Some(last) = self.last {
            self.rows[last.index()].links.next = Some(slot);
        } else {
            self.first = Some(slot);
        }
        self.last = Some(slot);
        self.len += 1;
        if let Some(key) = self.close_at(slot) {
            let rank = self
                .close_rank(key, slot)
                .unwrap_or_else(core::convert::identity);
            debug_assert!(self.closing.len() < self.closing.capacity());
            self.closing.insert(rank, slot);
            self.last_retirement = serial.get();
        }
    }

    fn unlink(&mut self, slot: Slot) {
        let Links { previous, next } = core::mem::take(&mut self.rows[slot.index()].links);
        if let Some(previous) = previous {
            self.rows[previous.index()].links.next = next;
        } else {
            self.first = next;
        }
        if let Some(next) = next {
            self.rows[next.index()].links.previous = previous;
        } else {
            self.last = previous;
        }
    }

    pub(super) fn admit(&mut self, id: EffectId<'i>) -> Result<(), Error> {
        let effect = self
            .rows
            .get_mut(id.slot.index())
            .and_then(|row| row.effect.as_mut())
            .filter(|effect| effect.id == id)
            .ok_or(Error::StaleGeneration)?;
        if effect.admitted {
            return Err(Error::Replay);
        }
        effect.admitted = true;
        self.unlink(id.slot);
        Ok(())
    }

    pub(super) fn complete(&mut self, id: EffectId<'i>) -> Result<Effect<'i>, Error> {
        if !self.original(id)?.admitted {
            return Err(Error::NotReady);
        }
        self.take_original(id.slot)
    }

    pub(super) fn reject(&mut self, id: EffectId<'i>) -> Result<Effect<'i>, Error> {
        if self.original(id)?.admitted {
            return Err(Error::Conflict);
        }
        self.take_original(id.slot)
    }

    fn take_original(&mut self, slot: Slot) -> Result<Effect<'i>, Error> {
        let owned = self.remove(slot).ok_or(Error::StaleGeneration)?;
        self.release_idle_storage();
        Ok(owned)
    }

    #[expect(
        clippy::expect_used,
        reason = "live close actions have exactly one indexed slot"
    )]
    fn remove(&mut self, slot: Slot) -> Option<Effect<'i>> {
        let admitted = self.effect_at(slot)?.admitted;
        if let Some(key) = self.close_at(slot) {
            let rank = self
                .close_rank(key, slot)
                .expect("live close action is indexed");
            self.closing.remove(rank);
        }
        if !admitted {
            self.unlink(slot);
        }
        let row = &mut self.rows[slot.index()];
        let effect = row.effect.take()?;
        row.links.next = self.free;
        self.free = Some(slot);
        self.len -= 1;
        self.payload_bytes -= effect.action.payload_bytes();
        Some(effect)
    }

    // Keep the current capacity until publication installs its reserved growth.
    pub(super) fn retain_queued(&mut self, mut keep: impl FnMut(&Action<'i>) -> bool) {
        let mut next = self.first;
        while let Some(slot) = next {
            next = self.rows[slot.index()].links.next;
            if self
                .effect_at(slot)
                .is_some_and(|effect| !keep(&effect.action))
            {
                drop(self.remove(slot));
            }
        }
    }

    pub(super) fn cancel_queued(&mut self, keep: impl FnMut(&Action<'i>) -> bool) {
        self.retain_queued(keep);
        self.release_idle_storage();
    }

    fn release_idle_storage(&mut self) {
        use super::storage::MIN_GROWTH;
        if self.is_empty() && self.rows.capacity() > MIN_GROWTH {
            self.rows = Vec::new();
            self.free = None;
        }
        if self.closing.is_empty() && self.closing.capacity() > MIN_GROWTH {
            self.closing = Vec::new();
        }
    }

    #[cfg(test)]
    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = &Effect<'i>> {
        let mut originals: Vec<_> = self
            .rows
            .iter()
            .filter_map(|row| row.effect.as_ref())
            .collect();
        originals.sort_unstable_by_key(|effect| effect.id.serial);
        originals.into_iter()
    }
}
