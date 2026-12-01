//! A slot bitmap with summaries for searches across empty or full words.

use alloc::vec::Vec;
use gnunet_types::Error;

pub(super) const WIDTH: usize = u64::BITS as usize;

#[derive(Clone, Copy, Default)]
struct Coverage {
    marked: u64,
    full: u64,
}

impl Coverage {
    // Padding matches neither marked nor unmarked searches.
    const PADDING: Self = Self {
        marked: 0,
        full: u64::MAX,
    };

    const fn leaf(marked: u64) -> Self {
        Self {
            marked,
            full: if marked == u64::MAX { u64::MAX } else { 0 },
        }
    }

    fn flags(self) -> (bool, bool) {
        (self.marked != 0, self.full == u64::MAX)
    }

    fn set(&mut self, bit: usize, (any_marked, all_marked): (bool, bool)) {
        self.marked = replace(self.marked, bit, any_marked);
        self.full = replace(self.full, bit, all_marked);
    }
}

fn replace(word: u64, bit: usize, set: bool) -> u64 {
    let mask = 1 << bit;
    if set { word | mask } else { word & !mask }
}

enum Index {
    Inline(u64),
    // The first layer holds membership; each subsequent bit summarizes one
    // word in the preceding layer.
    Layered(Vec<Vec<Coverage>>),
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

    fn words(&self) -> usize {
        match &self.index {
            Index::Inline(_) => 1,
            Index::Layered(layers) => layers[0].len(),
        }
    }

    pub(super) fn reserve(&mut self, capacity: u32) -> Result<(), Error> {
        let words = (capacity as usize).div_ceil(WIDTH);
        if words > self.words() {
            self.index = self.rebuild(words)?;
        }
        self.reserved_extent = capacity;
        Ok(())
    }

    pub(super) fn reclaim(&mut self, capacity: u32) {
        let words = (capacity as usize).div_ceil(WIDTH).max(1);
        if words < self.words()
            && let Ok(compact) = self.rebuild(words)
        {
            self.index = compact;
        }
        self.reserved_extent = self.reserved_extent.min(capacity);
    }

    pub(super) fn reset_inline(&mut self) {
        debug_assert!(self.reserved_extent as usize <= WIDTH);
        self.index = Index::Inline(0);
        self.marked_until = 0;
    }

    fn rebuild(&self, words: usize) -> Result<Index, Error> {
        if words == 1 {
            let marked = match &self.index {
                Index::Inline(marked) => *marked,
                Index::Layered(layers) => layers[0][0].marked,
            };
            return Ok(Index::Inline(marked));
        }
        let mut depth = 1;
        let mut width = words;
        while width > 1 {
            width = width.div_ceil(WIDTH);
            depth += 1;
        }
        let mut layers = empty_vec(depth)?;
        let mut leaves = empty_vec(words)?;
        match &self.index {
            Index::Inline(marked) => leaves.push(Coverage::leaf(*marked)),
            Index::Layered(old) => leaves.extend_from_slice(&old[0][..words.min(old[0].len())]),
        }
        leaves.resize(words, Coverage::default());
        layers.push(leaves);
        for at in 0..depth - 1 {
            let children = &layers[at];
            let mut parent = empty_vec(children.len().div_ceil(WIDTH))?;
            for group in children.chunks(WIDTH) {
                let mut summary = Coverage::PADDING;
                for (bit, child) in group.iter().enumerate() {
                    summary.set(bit, child.flags());
                }
                parent.push(summary);
            }
            layers.push(parent);
        }
        Ok(Index::Layered(layers))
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

    fn update(&mut self, slot: usize, marked: bool) {
        match &mut self.index {
            Index::Inline(bits) => *bits = replace(*bits, slot, marked),
            Index::Layered(layers) => {
                let mut word = slot / WIDTH;
                let leaf = &mut layers[0][word];
                let before = leaf.flags();
                *leaf = Coverage::leaf(replace(leaf.marked, slot % WIDTH, marked));
                let mut flags = leaf.flags();
                if flags == before {
                    return;
                }
                for layer in &mut layers[1..] {
                    let coverage = &mut layer[word / WIDTH];
                    let before = coverage.flags();
                    coverage.set(word % WIDTH, flags);
                    flags = coverage.flags();
                    if flags == before {
                        break;
                    }
                    word /= WIDTH;
                }
            }
        }
    }

    pub(super) fn first_marked_from(&self, from: usize) -> Option<usize> {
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

    fn matching_word(&self, from: usize, search: Search) -> Option<(usize, u64)> {
        let (mut word, bit) = (from / WIDTH, from % WIDTH);
        let (leaves, layers) = match &self.index {
            Index::Inline(marked) => {
                let bits = search.leaf(*marked) & search.including(bit);
                return (word == 0 && bits != 0).then_some((0, bits));
            }
            Index::Layered(layers) => layers.split_first()?,
        };
        let marked = leaves.get(word)?.marked;
        let bits = search.leaf(marked) & search.including(bit);
        if bits != 0 {
            return Some((word * WIDTH, bits));
        }
        for (level, layer) in layers.iter().enumerate() {
            let (group, bit) = (word / WIDTH, word % WIDTH);
            // The child containing the starting offset has no further matches.
            let siblings = search.including(bit) & !(1 << bit);
            let bits = search.summary(layer[group]) & siblings;
            if let Some(bit) = search.pick(bits) {
                let mut child = group * WIDTH + bit;
                for summary in layers[..level].iter().rev() {
                    child = child * WIDTH + search.pick(search.summary(summary[child]))?;
                }
                return Some((child * WIDTH, search.leaf(leaves[child].marked)));
            }
            word = group;
        }
        None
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

    fn summary(self, coverage: Coverage) -> u64 {
        match self {
            Self::NextMarked => coverage.marked,
            Self::NextUnmarked | Self::PreviousUnmarked => !coverage.full,
        }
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

fn empty_vec<T>(capacity: usize) -> Result<Vec<T>, Error> {
    let mut vec = Vec::new();
    vec.try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    Ok(vec)
}
