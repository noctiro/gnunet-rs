//! Two minimum trees over stable slots. Nodes 1..n store winning slot indexes;
//! the leaves n..2n are implicit. The caller's clock chooses the applicable root.

use super::{AbsoluteTime, Error, Slot, reserve};
use alloc::vec::Vec;
use core::mem;

type Expiry = (AbsoluteTime, u64);
type Quota = (u32, Expiry);

fn expiry(slot: &Slot) -> Expiry {
    (slot.expiration, slot.serial)
}

fn quota(slot: &Slot) -> Quota {
    (slot.distance, expiry(slot))
}

#[derive(Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Priority {
    Expired(Expiry),
    Current(Quota),
}

pub(super) fn priority(slot: &Slot, now: AbsoluteTime) -> Priority {
    if slot.expiration < now {
        Priority::Expired(expiry(slot))
    } else {
        Priority::Current(quota(slot))
    }
}

struct Minimum {
    nodes: Vec<usize>,
}

impl Minimum {
    fn new(entries: usize) -> Result<Self, Error> {
        let mut nodes = reserve(entries)?;
        nodes.resize(entries, entries);
        Ok(Self { nodes })
    }

    fn winner(&self, node: usize) -> usize {
        if node < self.nodes.len() {
            self.nodes[node]
        } else {
            node - self.nodes.len()
        }
    }

    fn merge<Key: Ord>(&mut self, node: usize, slots: &[Slot], key: impl Fn(&Slot) -> Key) {
        let left = self.winner(node * 2);
        let right = self.winner(node * 2 + 1);
        let live = |index: usize| slots.get(index).filter(|slot| slot.live);
        self.nodes[node] = match (live(left), live(right)) {
            (Some(first), Some(second)) if key(first) > key(second) => right,
            (None, Some(_)) => right,
            _ => left,
        };
    }

    fn update<Key: Ord>(&mut self, slots: &[Slot], index: usize, key: impl Fn(&Slot) -> Key) {
        let mut node = (self.nodes.len() + index) / 2;
        while node != 0 {
            let previous = self.nodes[node];
            self.merge(node, slots, &key);
            if previous == self.nodes[node] && previous != index {
                break;
            }
            node /= 2;
        }
    }

    fn rebuild_prefix<Key: Ord>(&mut self, slots: &[Slot], end: usize, key: impl Fn(&Slot) -> Key) {
        for node in (1..end).rev() {
            self.merge(node, slots, &key);
        }
    }
}

pub(super) struct EvictionOrder {
    by_expiry: Minimum,
    by_quota: Minimum,
}

impl EvictionOrder {
    pub(super) fn new(entries: usize) -> Result<Self, Error> {
        Ok(Self {
            by_expiry: Minimum::new(entries)?,
            by_quota: Minimum::new(entries)?,
        })
    }

    pub(super) fn bytes(&self) -> Option<usize> {
        self.by_expiry
            .nodes
            .capacity()
            .checked_add(self.by_quota.nodes.capacity())?
            .checked_mul(mem::size_of::<usize>())
    }

    pub(super) fn earliest(&self, slots: &[Slot]) -> Option<usize> {
        if slots.is_empty() {
            return None;
        }
        let index = self.by_expiry.winner(1);
        slots.get(index)?.live.then_some(index)
    }

    pub(super) fn first(&self, slots: &[Slot], now: AbsoluteTime) -> Option<usize> {
        let earliest = self.earliest(slots)?;
        Some(if slots[earliest].expiration < now {
            earliest
        } else {
            self.by_quota.winner(1)
        })
    }

    pub(super) fn update(&mut self, slots: &[Slot], index: usize) {
        self.by_expiry.update(slots, index, expiry);
        self.by_quota.update(slots, index, quota);
    }

    pub(super) fn removed(&mut self, slots: &[Slot], removed: &[usize]) {
        let leaves = self.by_expiry.nodes.len();
        let height = usize::BITS - leaves.leading_zeros();
        if removed.len().saturating_mul(height as usize) < leaves {
            for &index in removed {
                self.update(slots, index);
            }
        } else {
            self.by_expiry.rebuild_prefix(slots, leaves, expiry);
            self.by_quota.rebuild_prefix(slots, leaves, quota);
        }
    }

    pub(super) fn cutoff(
        &mut self,
        slots: &[Slot],
        live: &[usize],
        protected: Option<usize>,
        required: usize,
        now: AbsoluteTime,
    ) -> Result<Priority, Error> {
        let work = &mut self.by_expiry.nodes[..live.len()];
        work.copy_from_slice(live);
        let cutoff = select_cutoff(work, slots, protected, required, now);
        self.by_expiry.rebuild_prefix(slots, live.len(), expiry);
        cutoff
    }
}

fn select_cutoff(
    mut candidates: &mut [usize],
    slots: &[Slot],
    protected: Option<usize>,
    mut required: usize,
    now: AbsoluteTime,
) -> Result<Priority, Error> {
    let cost = |index| {
        if Some(index) == protected {
            0
        } else {
            slots[index].cost()
        }
    };
    while !candidates.is_empty() {
        let (before, pivot, after) = candidates
            .select_nth_unstable_by_key(candidates.len() / 2, |&index| {
                priority(&slots[index], now)
            });
        let earlier = before.iter().map(|&index| cost(index)).sum::<usize>();
        if earlier >= required {
            candidates = before;
        } else {
            required -= earlier;
            let released = cost(*pivot);
            if released >= required {
                return Ok(priority(&slots[*pivot], now));
            }
            required -= released;
            candidates = after;
        }
    }
    Err(Error::Capacity)
}
