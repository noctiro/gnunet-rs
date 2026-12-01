//! A growable set of original slots with work to revisit on the next turn.
use super::{PackedSlot, Protocol};
use gnunet_resources::try_reserve_bounded;

const BITS: usize = u64::BITS as usize;

#[derive(Default)]
pub(super) struct Work {
    words: Vec<u64>,
    groups: Vec<u64>,
    populated: u64,
}

impl Work {
    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Protocol> {
        let limit_words = limit.div_ceil(BITS);
        let limit_groups = limit_words.div_ceil(BITS);
        if limit_groups > BITS {
            return Err(Protocol::Capacity);
        }
        let words = slot.after().div_ceil(BITS);
        grow(&mut self.words, words, limit_words)?;
        grow(&mut self.groups, words.div_ceil(BITS), limit_groups)
    }

    pub(super) fn set(&mut self, slot: PackedSlot, present: bool) {
        let (i, mask) = bit(slot.offset());
        let old = self.words[i];
        let new = if present { old | mask } else { old & !mask };
        if old == new {
            return;
        }
        self.words[i] = new;
        if (old == 0) == (new == 0) {
            return;
        }
        let (g, mask) = bit(i);
        if new != 0 {
            self.groups[g] |= mask;
            self.populated |= 1 << g;
        } else {
            self.groups[g] &= !mask;
            if self.groups[g] == 0 {
                self.populated &= !(1 << g);
            }
        }
    }

    pub(super) fn next_from(&self, offset: usize) -> Option<PackedSlot> {
        if self.populated == 0 {
            return None;
        }
        let i = offset / BITS;
        let rest = *self.words.get(i)? & suffix(offset);
        let (i, chosen) = if rest != 0 {
            (i, rest)
        } else {
            let i = self.next_word(i + 1)?;
            (i, self.words[i])
        };
        PackedSlot::from_offset(i * BITS + chosen.trailing_zeros() as usize)
    }

    fn next_word(&self, from: usize) -> Option<usize> {
        let group = from / BITS;
        let rest = *self.groups.get(group)? & suffix(from);
        if rest != 0 {
            return Some(group * BITS + rest.trailing_zeros() as usize);
        }
        let rest = self.populated & u64::MAX.checked_shl((group + 1) as u32).unwrap_or(0);
        if rest == 0 {
            return None;
        }
        let group = rest.trailing_zeros() as usize;
        Some(group * BITS + self.groups[group].trailing_zeros() as usize)
    }

    pub(super) fn reclaim(&mut self, extent: usize) {
        let words = extent.div_ceil(BITS);
        for (bits, len) in [
            (&mut self.words, words),
            (&mut self.groups, words.div_ceil(BITS)),
        ] {
            bits.truncate(len);
            super::super::reclaim_buffer(bits, len);
        }
    }
}

fn bit(offset: usize) -> (usize, u64) {
    (offset / BITS, 1 << (offset % BITS))
}

fn suffix(offset: usize) -> u64 {
    u64::MAX << (offset % BITS)
}

fn grow(bits: &mut Vec<u64>, len: usize, limit: usize) -> Result<(), Protocol> {
    if len > bits.len() {
        try_reserve_bounded(bits, limit, len - bits.len())?;
        bits.resize(len, 0);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skips_vacant_groups_and_reuses_trimmed_slots() -> Result<(), Protocol> {
        let limit = usize::from(u16::MAX);
        let slot = |n| PackedSlot::from_offset(n).ok_or(Protocol::Overflow);
        let low = slot(63)?;
        let high = slot(limit - 1)?;
        let mut work = Work::default();
        work.reserve(high, limit)?;
        work.set(low, true);
        work.set(high, true);
        if work.next_from(0) != Some(low)
            || work.next_from(low.after()) != Some(high)
            || work.next_from(high.after()).is_some()
        {
            return Err(Protocol::Conflict);
        }
        work.set(high, false);
        work.reclaim(low.after());
        if work.next_from(low.after()).is_some() {
            return Err(Protocol::Conflict);
        }
        work.reserve(high, limit)?;
        work.set(high, true);
        work.set(low, false);
        if work.next_from(0) != Some(high) {
            return Err(Protocol::Conflict);
        }
        work.set(high, false);
        if work.next_from(0).is_some() {
            return Err(Protocol::Conflict);
        }
        Ok(())
    }
}
