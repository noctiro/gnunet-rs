//! One bounded, contiguous range of cached receive sequences.

use alloc::vec::Vec;
use core::{iter::successors, num::NonZeroU8};
use gnunet_session_crypto::{Prk, session};
use gnunet_types::Error;

const INITIAL_KEYS: u8 = 128;
const REFILL_KEYS: u8 = 64;
const LOW_KEYS: u8 = 96;
const CACHE_SLOTS: u8 = 161;
const BUCKETS: usize = u8::MAX as usize + 1;
const _: () = {
    assert!(LOW_KEYS < INITIAL_KEYS && INITIAL_KEYS <= CACHE_SLOTS);
    assert!(REFILL_KEYS != 0 && REFILL_KEYS <= CACHE_SLOTS);
};

#[derive(Clone, Copy)]
#[repr(transparent)]
pub(super) struct Position(NonZeroU8);

impl Position {
    fn offset(self) -> usize {
        usize::from(self.0.get() - 1)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Slot {
    pub(super) kid: [u8; 32],
    next: Option<Position>,
    used: bool,
}

impl Slot {
    const fn unused(kid: [u8; 32]) -> Self {
        Self {
            kid,
            next: None,
            used: false,
        }
    }
}

pub(super) struct Candidate {
    pub(super) position: Position,
    pub(super) sequence: u32,
    pub(super) used: bool,
}

pub(super) struct KeyCache {
    slots: Vec<Slot>,
    // Bucket links are one-based positions in sequence order. Consumed rows
    // remain reachable until pruning so exact KIDs still classify replay.
    heads: [Option<Position>; BUCKETS],
    first_sequence: u32,
    available: u8,
}

pub(super) struct Refill {
    slots: [Slot; REFILL_KEYS as usize],
    count: u8,
    pruned: usize,
    granted: u32,
}

impl Refill {
    pub(super) fn granted(&self) -> u32 {
        self.granted
    }

    pub(super) fn edits<'a>(&'a self, cache: &'a KeyCache) -> (&'a [Slot], &'a [Slot]) {
        (
            &cache.slots[..self.pruned],
            &self.slots[..usize::from(self.count)],
        )
    }
}

impl KeyCache {
    pub(super) const CAPACITY: usize = CACHE_SLOTS as usize;

    pub(super) fn new(master: &Prk) -> Result<Self, Error> {
        let mut slots = Vec::new();
        slots
            .try_reserve_exact(usize::from(INITIAL_KEYS))
            .map_err(|_| Error::Capacity)?;
        for sequence in 1..=u32::from(INITIAL_KEYS) {
            slots.push(Slot::unused(session::udp_key_id(master, sequence)?));
        }
        let mut keys = Self {
            slots,
            heads: [None; BUCKETS],
            first_sequence: 1,
            available: INITIAL_KEYS,
        };
        keys.index();
        Ok(keys)
    }

    pub(super) fn records(&self) -> &[Slot] {
        &self.slots
    }

    pub(super) fn available(&self) -> usize {
        usize::from(self.available)
    }

    pub(super) fn granted(&self) -> u32 {
        self.first_sequence + (self.slots.len() as u32 - 1)
    }

    pub(super) fn candidates<'a>(
        &'a self,
        kid: &'a [u8; 32],
    ) -> impl Iterator<Item = Candidate> + 'a {
        successors(self.heads[usize::from(kid[0])], |at| {
            self.slots[at.offset()].next
        })
        .filter_map(|position| {
            let at = position.offset();
            let slot = &self.slots[at];
            (slot.kid == *kid).then(|| Candidate {
                position,
                sequence: self.first_sequence + at as u32,
                used: slot.used,
            })
        })
    }

    pub(super) fn consume(&mut self, position: Position) {
        self.slots[position.offset()].used = true;
        self.available -= 1;
    }

    pub(super) fn prepare_refill_after_use(
        &mut self,
        master: &Prk,
    ) -> Result<Option<Refill>, Error> {
        let current = self.granted();
        if self.available > LOW_KEYS || current == u32::MAX {
            return Ok(None);
        }
        let count = (u32::MAX - current).min(u32::from(REFILL_KEYS));
        let granted = current + count;
        let minimum = granted.saturating_sub(u32::from(CACHE_SLOTS) - 1);
        let pruned = minimum.saturating_sub(self.first_sequence) as usize;
        self.slots
            .try_reserve_exact(count as usize - pruned)
            .map_err(|_| Error::Capacity)?;
        let mut slots = [Slot::unused([0; 32]); REFILL_KEYS as usize];
        for (index, sequence) in (current + 1..=granted).enumerate() {
            slots[index] = Slot::unused(session::udp_key_id(master, sequence)?);
        }
        Ok(Some(Refill {
            slots,
            count: count as u8,
            pruned,
            granted,
        }))
    }

    pub(super) fn refill(&mut self, plan: Refill) {
        let removed = &self.slots[..plan.pruned];
        self.available -= removed.iter().filter(|slot| !slot.used).count() as u8;
        drop(self.slots.drain(..plan.pruned));
        self.slots
            .extend_from_slice(&plan.slots[..usize::from(plan.count)]);
        self.first_sequence += plan.pruned as u32;
        self.available += plan.count;
        self.index();
    }

    fn index(&mut self) {
        self.heads.fill(None);
        for (position, row) in (1..=CACHE_SLOTS).zip(self.slots.iter_mut()).rev() {
            let head = &mut self.heads[usize::from(row.kid[0])];
            row.next = core::mem::replace(head, NonZeroU8::new(position).map(Position));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assertions check exact selector order and final sequence arithmetic"
    )]
    fn final_refill_keeps_live_collision_members_and_expires_only_old_sequences()
    -> Result<(), Error> {
        let last_grant = u32::MAX;
        let remaining = 17;
        let first_sequence = last_grant - (u32::from(CACHE_SLOTS) - 1) - remaining;
        let mut slots: Vec<_> = (0..CACHE_SLOTS)
            .map(|i| {
                let mut kid = [0x61; 32];
                kid[31] = i;
                let mut slot = Slot::unused(kid);
                slot.used = i < 100;
                slot
            })
            .collect();
        let mut repeated = [0x61; 32];
        repeated[31] = u8::MAX;
        slots[12].kid = repeated;
        slots[80].kid = repeated;
        slots[145].kid = repeated;
        let mut cache = KeyCache {
            slots,
            heads: [None; BUCKETS],
            first_sequence,
            available: CACHE_SLOTS - 100,
        };
        cache.index();
        let candidates = |cache: &KeyCache| {
            cache
                .candidates(&repeated)
                .map(|row| (row.sequence, row.used))
                .collect::<Vec<_>>()
        };
        assert_eq!(
            candidates(&cache),
            [
                (first_sequence + 12, true),
                (first_sequence + 80, true),
                (first_sequence + 145, false)
            ]
        );
        let position = cache
            .candidates(&repeated)
            .last()
            .ok_or(Error::NotFound)?
            .position;
        let master = Prk::from_bytes([0x73; 32]);
        let refill = cache
            .prepare_refill_after_use(&master)?
            .ok_or(Error::NotReady)?;
        cache.consume(position);
        cache.refill(refill);
        assert_eq!(cache.granted(), last_grant);
        assert_eq!(
            candidates(&cache),
            [(first_sequence + 80, true), (first_sequence + 145, true)]
        );
        let final_kid = session::udp_key_id(&master, last_grant)?;
        let final_key = cache.candidates(&final_kid).next().ok_or(Error::NotFound)?;
        assert_eq!((final_key.sequence, final_key.used), (last_grant, false));
        assert_eq!(
            cache.available(),
            cache.records().iter().filter(|slot| !slot.used).count()
        );
        assert!(cache.prepare_refill_after_use(&master)?.is_none());
        Ok(())
    }
}
