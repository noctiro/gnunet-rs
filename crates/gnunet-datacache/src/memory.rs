//! Stable slots and bounded indexes. The key directory's unused suffix holds free slots.
mod eviction;
use crate::{
    ANY, AbsoluteTime, Block, Cache, Evicted, EvictionReason, Key, Limits, PathElement, PutKind,
    PutOutcome, Stats, Storage,
};
use alloc::vec::Vec;
use core::{cmp::Ordering, iter::FusedIterator, mem, ops::Range};
use eviction::EvictionOrder;
use gnunet_types::Error;
struct Slot {
    live: bool,
    key: Key,
    expiration: AbsoluteTime,
    truncation_peer: [u8; 32],
    kind: u32,
    options: u32,
    distance: u32,
    serial: u64,
    data: Vec<u8>,
    path: Vec<PathElement>,
}
impl Slot {
    fn block(&self) -> Block<'_> {
        Block {
            key: self.key,
            expiration: self.expiration,
            truncation_peer: self.truncation_peer,
            put_path: &self.path,
            data: &self.data,
            block_type: self.kind,
            route_options: self.options,
        }
    }
    fn cost(&self) -> usize {
        self.data.capacity() + self.path.capacity() * mem::size_of::<PathElement>()
    }
}
fn compare(a: &Slot, b: &Slot) -> Ordering {
    a.key
        .cmp(&b.key)
        .then_with(|| b.expiration.cmp(&a.expiration))
        .then_with(|| a.serial.cmp(&b.serial))
}
fn reserve<T>(n: usize) -> Result<Vec<T>, Error> {
    let mut values = Vec::new();
    values.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
    Ok(values)
}
fn copy<T: Copy>(values: &[T]) -> Result<Vec<T>, Error> {
    let mut out = reserve(values.len())?;
    out.extend_from_slice(values);
    Ok(out)
}
/// Actual bounded in-memory transient store. Fixed slots and indexes are charged
/// at construction; retained payload and typed path capacities are charged once.
/// No bloom filter/file, plugin, clock, executor, native IO or crypto operation.
pub struct Memory {
    limits: Limits,
    slots: Vec<Slot>,
    by_key: Vec<usize>,
    eviction: EvictionOrder,
    stats: Stats,
    next: u64,
}
impl Memory {
    /// Reserve all metadata and eviction workspace before use. The configured
    /// quota must hold those actual capacities, including every path/data owner.
    pub fn new(limits: Limits) -> Result<Self, Error> {
        let estimate = limits
            .entries
            .checked_mul(mem::size_of::<Slot>() + 3 * mem::size_of::<usize>())
            .ok_or(Error::Overflow)?;
        limits
            .path_elements
            .checked_mul(mem::size_of::<PathElement>())
            .ok_or(Error::Overflow)?;
        if estimate > limits.bytes {
            return Err(Error::InvalidInput);
        }
        let slots = reserve(limits.entries)?;
        let by_key = reserve(limits.entries)?;
        let eviction = EvictionOrder::new(limits.entries)?;
        let metadata = slots
            .capacity()
            .checked_mul(mem::size_of::<Slot>())
            .and_then(|bytes| {
                bytes.checked_add(by_key.capacity().checked_mul(mem::size_of::<usize>())?)
            })
            .and_then(|bytes| bytes.checked_add(eviction.bytes()?))
            .ok_or(Error::Overflow)?;
        if metadata > limits.bytes {
            return Err(Error::Capacity);
        }
        Ok(Self {
            limits,
            slots,
            by_key,
            eviction,
            stats: Stats {
                metadata_bytes: metadata,
                ..Stats::default()
            },
            next: 1,
        })
    }
    fn keys(&self) -> &[usize] {
        &self.by_key[..self.stats.entries]
    }
    fn range(&self, key: &Key) -> Range<usize> {
        let keys = self.keys();
        let begin = keys.partition_point(|&index| self.slots[index].key < *key);
        let tail = &keys[begin..];
        let count = match tail {
            [] => 0,
            [first, ..] if self.slots[*first].key != *key => 0,
            [_, second, ..] if self.slots[*second].key == *key => {
                tail.partition_point(|&index| self.slots[index].key == *key)
            }
            _ => 1,
        };
        begin..begin + count
    }
    fn remove(&mut self, index: usize, now: AbsoluteTime, record: bool) -> Evicted {
        let slot = &mut self.slots[index];
        let released = slot.cost();
        let reason = if slot.expiration < now {
            EvictionReason::Expired
        } else {
            EvictionReason::Quota
        };
        let removed = Evicted {
            key: slot.key,
            block_type: slot.kind,
            released_bytes: released,
            reason,
        };
        self.stats.data_bytes -= slot.data.capacity();
        self.stats.path_bytes -= slot.path.capacity() * mem::size_of::<PathElement>();
        slot.data = Vec::new();
        slot.path = Vec::new();
        slot.live = false;
        self.stats.entries -= 1;
        if record {
            match reason {
                EvictionReason::Expired => {
                    self.stats.expired = self.stats.expired.saturating_add(1)
                }
                EvictionReason::Quota => self.stats.evicted = self.stats.evicted.saturating_add(1),
            }
        }
        removed
    }
    fn position(&self, index: usize) -> usize {
        let slot = &self.slots[index];
        self.keys()
            .partition_point(|&other| compare(&self.slots[other], slot) == Ordering::Less)
    }
    fn remove_one(&mut self, index: usize, now: AbsoluteTime) -> Evicted {
        let position = self.position(index);
        self.by_key[position..self.stats.entries].rotate_left(1);
        let removed = self.remove(index, now, true);
        self.eviction.update(&self.slots, index);
        removed
    }
    fn remove_matching(
        &mut self,
        now: AbsoluteTime,
        matches: impl Fn(usize, &Slot) -> bool,
    ) -> usize {
        let original = self.stats.entries;
        let mut kept = 0;
        for position in 0..original {
            let index = self.by_key[position];
            if matches(index, &self.slots[index]) {
                self.remove(index, now, true);
            } else {
                if kept != position {
                    self.by_key.swap(kept, position);
                }
                kept += 1;
            }
        }
        if kept != 0 && original != kept {
            self.eviction
                .removed(&self.slots, &self.by_key[kept..original]);
        }
        original - kept
    }
    fn admit(
        &mut self,
        protected: Option<usize>,
        cost: usize,
        now: AbsoluteTime,
    ) -> Result<usize, Error> {
        if cost > self.limits.bytes - self.stats.metadata_bytes {
            return Err(Error::TooLarge);
        }
        let previous = protected.map_or(0, |index| self.slots[index].cost());
        let after = (self.stats.accounted_bytes() - previous)
            .checked_add(cost)
            .ok_or(Error::Overflow)?;
        if after <= self.limits.bytes
            && (protected.is_some() || self.stats.entries < self.limits.entries)
        {
            return Ok(0);
        }
        let required = after.saturating_sub(self.limits.bytes);
        let first = self
            .eviction
            .first(&self.slots, now)
            .ok_or(Error::Capacity)?;
        if Some(first) != protected && self.slots[first].cost() >= required {
            self.remove_one(first, now);
            return Ok(1);
        }
        let cutoff = self.eviction.cutoff(
            &self.slots,
            &self.by_key[..self.stats.entries],
            protected,
            required,
            now,
        )?;
        Ok(self.remove_matching(now, |index, slot| {
            Some(index) != protected && eviction::priority(slot, now) <= cutoff
        }))
    }
    fn refresh(
        &mut self,
        index: usize,
        position: usize,
        block: Block<'_>,
        now: AbsoluteTime,
    ) -> Result<usize, Error> {
        let slot = &self.slots[index];
        if block.expiration < slot.expiration {
            return Ok(0);
        }
        let newer = block.expiration > slot.expiration;
        let evicted = if block.put_path.len() > slot.path.capacity() {
            let path = copy(block.put_path)?;
            let cost = slot
                .data
                .capacity()
                .checked_add(path.capacity() * mem::size_of::<PathElement>())
                .ok_or(Error::Overflow)?;
            let evicted = self.admit(Some(index), cost, now)?;
            let slot = &mut self.slots[index];
            self.stats.path_bytes +=
                (path.capacity() - slot.path.capacity()) * mem::size_of::<PathElement>();
            slot.path = path;
            evicted
        } else {
            let path = &mut self.slots[index].path;
            path.clear();
            path.extend_from_slice(block.put_path);
            0
        };
        self.slots[index].truncation_peer = block.truncation_peer;
        self.slots[index].options = block.route_options;
        if newer {
            let position = if evicted == 0 {
                position
            } else {
                self.position(index)
            };
            self.slots[index].expiration = block.expiration;
            self.eviction.update(&self.slots, index);
            let slot = &self.slots[index];
            let preceding = &self.by_key[..position];
            if preceding
                .last()
                .is_some_and(|&other| compare(&self.slots[other], slot).is_gt())
            {
                let start =
                    preceding.partition_point(|&other| compare(&self.slots[other], slot).is_lt());
                self.by_key[start..=position].rotate_right(1);
            }
        }
        Ok(evicted)
    }
}
impl Storage for Memory {
    type Matches<'a> = Matches<'a>;
    fn put(
        &mut self,
        xor_distance: u32,
        block: Block<'_>,
        now: AbsoluteTime,
    ) -> Result<PutOutcome, Error> {
        if block.expiration < now {
            return Err(Error::Timeout);
        }
        if block.data.len() > self.limits.value_bytes
            || block.put_path.len() > self.limits.path_elements
        {
            return Err(Error::TooLarge);
        }
        let minimum = block
            .data
            .len()
            .checked_add(
                block
                    .put_path
                    .len()
                    .checked_mul(mem::size_of::<PathElement>())
                    .ok_or(Error::Overflow)?,
            )
            .ok_or(Error::Overflow)?;
        if minimum > self.limits.bytes.saturating_sub(self.stats.metadata_bytes) {
            return Err(Error::TooLarge);
        }
        let range = self.range(&block.key);
        let existing = self.by_key[range.clone()].iter().position(|&index| {
            let slot = &self.slots[index];
            slot.kind == block.block_type && slot.data == block.data
        });
        if let Some(offset) = existing {
            let position = range.start + offset;
            let index = self.by_key[position];
            let evicted = self.refresh(index, position, block, now)?;
            self.stats.duplicates = self.stats.duplicates.saturating_add(1);
            return Ok(PutOutcome {
                kind: PutKind::Duplicate,
                evicted,
            });
        }
        let next = self.next.checked_add(1).ok_or(Error::Overflow)?;
        let slot = Slot {
            live: true,
            key: block.key,
            expiration: block.expiration,
            truncation_peer: block.truncation_peer,
            kind: block.block_type,
            options: block.route_options,
            distance: xor_distance,
            serial: self.next,
            data: copy(block.data)?,
            path: copy(block.put_path)?,
        };
        let evicted = self.admit(None, slot.cost(), now)?;
        let position = if evicted == 0 && range.is_empty() {
            range.start
        } else {
            self.keys()
                .partition_point(|&other| compare(&self.slots[other], &slot).is_lt())
        };
        self.stats.data_bytes += slot.data.capacity();
        self.stats.path_bytes += slot.path.capacity() * mem::size_of::<PathElement>();
        let index = if let Some(&free) = self.by_key.get(self.stats.entries) {
            self.slots[free] = slot;
            self.by_key[position..=self.stats.entries].rotate_right(1);
            free
        } else {
            let index = self.slots.len();
            self.slots.push(slot);
            self.by_key.insert(position, index);
            index
        };
        self.stats.entries += 1;
        self.stats.insertions = self.stats.insertions.saturating_add(1);
        self.next = next;
        self.eviction.update(&self.slots, index);
        Ok(PutOutcome {
            kind: PutKind::Inserted,
            evicted,
        })
    }
    fn get(&self, key: Key, kind: u32, now: AbsoluteTime) -> Result<Matches<'_>, Error> {
        Ok(Matches {
            slots: &self.slots,
            current: &self.by_key[self.range(&key)],
            wrap: None,
            kind,
            remaining: usize::MAX,
            now,
        })
    }
    fn get_closest(
        &self,
        target: Key,
        kind: u32,
        limit: usize,
        now: AbsoluteTime,
    ) -> Result<Matches<'_>, Error> {
        let keys = self.keys();
        let begin = keys.partition_point(|&index| self.slots[index].key < target);
        let (wrap, current) = keys.split_at(begin);
        Ok(Matches {
            slots: &self.slots,
            current,
            wrap: Some(wrap),
            kind,
            remaining: limit,
            now,
        })
    }
    fn expire_before(&mut self, now: AbsoluteTime) -> Result<usize, Error> {
        if self
            .eviction
            .earliest(&self.slots)
            .is_none_or(|index| self.slots[index].expiration >= now)
        {
            return Ok(0);
        }
        Ok(self.remove_matching(now, |_, slot| slot.expiration < now))
    }
    fn evict_one(&mut self, now: AbsoluteTime) -> Result<Option<Evicted>, Error> {
        let selected = self.eviction.first(&self.slots, now);
        Ok(selected.map(|index| self.remove_one(index, now)))
    }
    fn clear(&mut self) -> Result<usize, Error> {
        let count = self.stats.entries;
        for position in 0..count {
            self.remove(self.by_key[position], AbsoluteTime::UNIX_EPOCH, false);
        }
        Ok(count)
    }
    fn stats(&self) -> Stats {
        self.stats
    }
}
/// Borrowed allocation-free result stream. Its one immutable owner borrow
/// prevents mutation while a callback/consumer retains any returned block.
pub struct Matches<'a> {
    slots: &'a [Slot],
    current: &'a [usize],
    wrap: Option<&'a [usize]>,
    kind: u32,
    remaining: usize,
    now: AbsoluteTime,
}
impl<'a> Iterator for Matches<'a> {
    type Item = Result<Block<'a>, Error>;
    fn next(&mut self) -> Option<Self::Item> {
        while self.remaining != 0 {
            if self.current.is_empty() {
                self.current = self.wrap.take()?;
            }
            let &index = self.current.split_off_first()?;
            let slot = &self.slots[index];
            if !slot.live {
                self.remaining = 0;
                return Some(Err(Error::Stale));
            }
            if slot.expiration < self.now || self.kind != ANY && self.kind != slot.kind {
                continue;
            }
            self.remaining -= 1;
            return Some(Ok(slot.block()));
        }
        None
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        let available = self.current.len() + self.wrap.map_or(0, <[usize]>::len);
        (0, Some(self.remaining.min(available)))
    }
}
impl FusedIterator for Matches<'_> {}
impl Cache<Memory> {
    /// Construct the actual alloc-backed local transient cache without native IO.
    pub fn memory(limits: Limits) -> Result<Self, Error> {
        Ok(Self::new(Memory::new(limits)?))
    }
}
