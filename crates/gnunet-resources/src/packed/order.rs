//! A slot bitmap with summaries for searches across empty or full words.

use alloc::{boxed::Box, vec::Vec};
use gnunet_types::Error;

pub(super) const WIDTH: usize = u64::BITS as usize;

fn replace(word: u64, bit: usize, set: bool) -> u64 {
    let mask = 1 << bit;
    if set { word | mask } else { word & !mask }
}

enum Index {
    Inline(u64),
    Layered(Layers),
}

struct Layers {
    leaves: usize,
    words: Box<[u64]>,
}

impl Layers {
    fn new(leaves: usize, previous: &[u64]) -> Result<Self, Error> {
        let mut count = leaves;
        let mut width = leaves;
        while width > 1 {
            width = width.div_ceil(WIDTH);
            count += 2 * width;
        }
        let mut words = Vec::new();
        words
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        words.extend_from_slice(&previous[..previous.len().min(leaves)]);
        words.resize(count, 0);
        let (membership, summaries) = words.split_at_mut(leaves);
        let (marked, unmarked) = summaries.split_at_mut(summaries.len() / 2);
        Self::summarize(membership, marked, 0);
        Self::summarize(membership, unmarked, u64::MAX);
        Ok(Self {
            leaves,
            words: words.into_boxed_slice(),
        })
    }

    fn summarize<'a>(mut children: &'a [u64], mut levels: &'a mut [u64], mut empty: u64) {
        while !levels.is_empty() {
            let (parents, rest) = levels.split_at_mut(children.len().div_ceil(WIDTH));
            for (group, parent) in children.chunks(WIDTH).zip(parents.iter_mut()) {
                let mut mask = 0;
                for (bit, &word) in group.iter().enumerate() {
                    mask |= u64::from(word != empty) << bit;
                }
                *parent = mask;
            }
            children = parents;
            levels = rest;
            empty = 0;
        }
    }

    fn update(&mut self, slot: usize, marked: bool) {
        let mut child = slot / WIDTH;
        let old = self.words[child];
        let new = replace(old, slot % WIDTH, marked);
        self.words[child] = new;
        let summaries = &mut self.words[self.leaves..];
        let (any_marked, any_unmarked) = summaries.split_at_mut(summaries.len() / 2);
        let (mut levels, mut present) = if (old == 0) != (new == 0) {
            (any_marked, new != 0)
        } else if (old == u64::MAX) != (new == u64::MAX) {
            (any_unmarked, new != u64::MAX)
        } else {
            return;
        };
        let mut width = self.leaves;
        while width > 1 {
            let parent = child / WIDTH;
            let old = levels[parent];
            let new = replace(old, child % WIDTH, present);
            levels[parent] = new;
            if (old == 0) == (new == 0) {
                break;
            }
            present = new != 0;
            child = parent;
            width = width.div_ceil(WIDTH);
            levels = &mut levels[width..];
        }
    }

    fn matching_word(&self, from: usize, search: Search) -> Option<(usize, u64)> {
        let word = from / WIDTH;
        let (leaves, summaries) = self.words.split_at(self.leaves);
        let bits = search.leaf(*leaves.get(word)?) & search.including(from % WIDTH);
        if bits != 0 {
            return Some((word * WIDTH, bits));
        }
        let (marked, unmarked) = summaries.split_at(summaries.len() / 2);
        let levels = match search {
            Search::NextMarked => marked,
            Search::NextUnmarked | Search::PreviousUnmarked => unmarked,
        };
        let child = search.sibling(levels, leaves.len(), word)?;
        Some((child * WIDTH, search.leaf(leaves[child])))
    }
}

pub(super) struct Order {
    index: Index,
    // Slots prepared by the owner.
    reserved_extent: u32,
    // Upper bound on offsets previously marked, including bits
    // retained after the directory truncates. Untouched appends skip updates.
    marked_until: u32,
}

impl Default for Order {
    fn default() -> Self {
        Self {
            index: Index::Inline(0),
            reserved_extent: 0,
            marked_until: 0,
        }
    }
}

impl Order {
    pub(super) const fn prepared(&self) -> u32 {
        self.reserved_extent
    }

    pub(super) fn covers(&self, slot: u32) -> bool {
        slot < self.reserved_extent
    }

    fn leaves(&self) -> &[u64] {
        match &self.index {
            Index::Inline(marked) => core::slice::from_ref(marked),
            Index::Layered(layers) => &layers.words[..layers.leaves],
        }
    }

    pub(super) fn reserve(&mut self, capacity: u32) -> Result<(), Error> {
        let words = (capacity as usize).div_ceil(WIDTH);
        if words > self.leaves().len() {
            self.index = Index::Layered(Layers::new(words, self.leaves())?);
        }
        self.reserved_extent = capacity;
        Ok(())
    }

    pub(super) fn reclaim(&mut self, capacity: u32) {
        let words = (capacity as usize).div_ceil(WIDTH).max(1);
        if words < self.leaves().len() {
            if words == 1 {
                self.index = Index::Inline(self.leaves()[0]);
            } else if let Ok(compact) = Layers::new(words, self.leaves()) {
                self.index = Index::Layered(compact);
            }
        }
        self.reserved_extent = self.reserved_extent.min(capacity);
    }

    pub(super) fn unmark(&mut self, slot: usize) {
        if slot < self.marked_until as usize {
            self.update(slot, false);
        }
    }

    pub(super) fn mark(&mut self, slot: usize) {
        self.marked_until = self.marked_until.max((slot + 1) as u32);
        self.update(slot, true);
    }

    #[inline]
    fn update(&mut self, slot: usize, marked: bool) {
        match &mut self.index {
            Index::Inline(bits) => *bits = replace(*bits, slot, marked),
            Index::Layered(layers) => layers.update(slot, marked),
        }
    }

    pub(super) fn is_marked(&self, slot: usize) -> bool {
        if slot >= self.reserved_extent as usize {
            return false;
        }
        let word = match &self.index {
            Index::Inline(marked) => *marked,
            Index::Layered(layers) => layers.words[slot / WIDTH],
        };
        word & (1 << (slot % WIDTH)) != 0
    }

    pub(super) fn first_marked_from(&self, from: usize) -> Option<usize> {
        if from >= self.marked_until as usize {
            return None;
        }
        let search = Search::NextMarked;
        let (base, bits) = self.matching_word(from, search)?;
        Some(base + search.pick(bits)?)
    }

    pub(super) fn last_live_before(&self, end: usize) -> Option<usize> {
        let search = Search::PreviousUnmarked;
        let (base, bits) = self.matching_word(end.checked_sub(1)?, search)?;
        Some(base + search.pick(bits)?)
    }

    /// Base offset and mask for the next live word in the requested range.
    pub(super) fn live_word_from(&self, from: usize, end: usize) -> Option<(usize, u64)> {
        let (base, bits) = self.matching_word(from, Search::NextUnmarked)?;
        let count = end.checked_sub(base)?.min(WIDTH);
        let mask = u64::MAX.checked_shr((WIDTH - count) as u32).unwrap_or(0);
        let bits = bits & mask;
        (bits != 0).then_some((base, bits))
    }

    #[inline]
    fn matching_word(&self, from: usize, search: Search) -> Option<(usize, u64)> {
        match &self.index {
            Index::Inline(marked) => {
                let bits = search.leaf(*marked) & search.including(from % WIDTH);
                (from < WIDTH && bits != 0).then_some((0, bits))
            }
            Index::Layered(layers) => layers.matching_word(from, search),
        }
    }
}

#[derive(Clone, Copy)]
enum Search {
    NextMarked,
    NextUnmarked,
    PreviousUnmarked,
}

impl Search {
    fn leaf(self, marked: u64) -> u64 {
        match self {
            Self::NextMarked => marked,
            Self::NextUnmarked | Self::PreviousUnmarked => !marked,
        }
    }

    fn sibling(self, levels: &[u64], mut width: usize, mut child: usize) -> Option<usize> {
        const DEPTH: usize = u32::BITS.div_ceil(WIDTH.ilog2()) as usize - 1;
        let mut starts = [0; DEPTH];
        let mut start = 0;
        for depth in 0..DEPTH {
            let (group, bit) = (child / WIDTH, child % WIDTH);
            let siblings = levels[start + group] & self.including(bit) & !(1 << bit);
            if let Some(next) = self.pick(siblings) {
                child = group * WIDTH + next;
                for &lower in starts[..depth].iter().rev() {
                    child = child * WIDTH + self.pick(levels[lower + child])?;
                }
                return Some(child);
            }
            width = width.div_ceil(WIDTH);
            if width == 1 {
                break;
            }
            starts[depth] = start;
            start += width;
            child = group;
        }
        None
    }

    fn including(self, bit: usize) -> u64 {
        match self {
            Self::NextMarked | Self::NextUnmarked => u64::MAX << bit,
            Self::PreviousUnmarked => u64::MAX >> (WIDTH - 1 - bit),
        }
    }

    fn pick(self, bits: u64) -> Option<usize> {
        (bits != 0).then(|| match self {
            Self::NextMarked | Self::NextUnmarked => bits.trailing_zeros() as usize,
            Self::PreviousUnmarked => WIDTH - 1 - bits.leading_zeros() as usize,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn storage_tracks_membership_words_and_returns_to_inline() -> Result<(), Error> {
        let mut order = Order::default();
        order.reserve(WIDTH as u32)?;
        order.mark(WIDTH - 1);
        assert!(matches!(order.index, Index::Inline(_)));

        for (capacity, leaves, summaries) in [
            (WIDTH + 1, 2, 1),
            (WIDTH * WIDTH, WIDTH, 1),
            (WIDTH * WIDTH + 1, WIDTH + 1, 3),
        ] {
            order.reserve(capacity as u32)?;
            let Index::Layered(layers) = &order.index else {
                return Err(Error::Capacity);
            };
            assert_eq!(layers.leaves, leaves);
            assert_eq!(layers.words.len(), leaves + 2 * summaries);
        }

        order.reclaim(WIDTH as u32);
        assert!(matches!(order.index, Index::Inline(_)));
        assert_eq!(order.first_marked_from(0), Some(WIDTH - 1));
        Ok(())
    }

    #[test]
    fn searches_skip_whole_subtrees_in_both_directions_after_rebuild() -> Result<(), Error> {
        const BOUNDARY: usize = WIDTH * WIDTH * WIDTH;
        let mut order = Order::default();
        order.reserve(BOUNDARY as u32)?;
        order.mark(1);
        order.reserve((BOUNDARY + 3) as u32)?;
        order.mark(BOUNDARY + 2);
        assert_eq!(order.first_marked_from(2), Some(BOUNDARY + 2));
        assert_eq!(order.first_marked_from(BOUNDARY + 3), None);
        for slot in 2..BOUNDARY + 2 {
            order.mark(slot);
        }
        assert_eq!(order.last_live_before(BOUNDARY + 3), Some(0));
        assert_eq!(order.live_word_from(1, BOUNDARY + 3), None);
        order.unmark(BOUNDARY + 1);
        assert_eq!(order.live_word_from(1, BOUNDARY + 3), Some((BOUNDARY, 2)));
        assert_eq!(order.last_live_before(BOUNDARY + 3), Some(BOUNDARY + 1));
        order.reclaim((WIDTH + 1) as u32);
        order.reserve((BOUNDARY + 3) as u32)?;
        assert_eq!(order.first_marked_from(0), Some(1));
        assert_eq!(order.last_live_before(WIDTH + 1), Some(0));
        assert_eq!(order.first_marked_from(2 * WIDTH), None);
        assert_eq!(
            order.live_word_from(2 * WIDTH, BOUNDARY),
            Some((2 * WIDTH, u64::MAX))
        );
        Ok(())
    }
}
