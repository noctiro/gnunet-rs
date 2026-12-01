//! Ordered index of buckets that may yield a key during one difference round.

use super::{Cell, Decode, Ibf, MAX_HASHES};
use core::{mem::size_of, ops::Range};
use gnunet_types::Error;

const WORD_BYTES: usize = size_of::<u64>();
const WIDTH: usize = u64::BITS as usize;
const LEVELS: usize = u32::BITS.div_ceil(u64::BITS.ilog2()) as usize;
type Word = [u8; WORD_BYTES];

struct Layout {
    offsets: [u32; LEVELS + 1],
    levels: usize,
}

impl Layout {
    const fn new(mut buckets: u32) -> Self {
        let mut offsets = [0; LEVELS + 1];
        let mut levels = 0;
        loop {
            buckets = buckets.div_ceil(WIDTH as u32);
            offsets[levels + 1] = offsets[levels] + buckets;
            levels += 1;
            if buckets <= 1 {
                return Self { offsets, levels };
            }
        }
    }

    const fn bytes(&self) -> usize {
        self.offsets[self.levels] as usize * WORD_BYTES
    }

    fn level(&self, level: usize) -> Range<usize> {
        self.offsets[level] as usize..self.offsets[level + 1] as usize
    }

    fn words<'scratch>(&self, scratch: &'scratch mut [u8]) -> Result<&'scratch mut [Word], Error> {
        let bytes = scratch.get_mut(..self.bytes()).ok_or(Error::Capacity)?;
        Ok(bytes.as_chunks_mut::<WORD_BYTES>().0)
    }

    fn first(&self, words: &[Word]) -> Option<usize> {
        let mut index = 0;
        for &start in self.offsets[..self.levels].iter().rev() {
            let word = u64::from_ne_bytes(words[start as usize + index]);
            if word == 0 {
                return None;
            }
            index = index * WIDTH + word.trailing_zeros() as usize;
        }
        Some(index)
    }

    fn set(&self, words: &mut [Word], mut index: usize, mut present: bool) {
        for &start in &self.offsets[..self.levels] {
            let group = index / WIDTH;
            let slot = &mut words[start as usize + group];
            let bit = 1 << (index % WIDTH);
            let old = u64::from_ne_bytes(*slot);
            let new = if present { old | bit } else { old & !bit };
            *slot = new.to_ne_bytes();
            if (new == 0) == (old == 0) {
                return;
            }
            present = new != 0;
            index = group;
        }
    }
}

pub(crate) const fn bytes(buckets: u32) -> usize {
    Layout::new(buckets).bytes()
}

/// An index and its scratch belong to the same filter until peeling ends.
pub(crate) struct PeelIndex {
    layout: Layout,
    nonempty: usize,
}

impl PeelIndex {
    pub(crate) fn start(filter: &Ibf<'_>, scratch: &mut [u8]) -> Result<Self, Error> {
        let layout = Layout::new(filter.len() as u32);
        let words = layout.words(scratch)?;
        let mut nonempty = 0;
        for (word, cells) in words[layout.level(0)]
            .iter_mut()
            .zip(filter.cells.chunks(WIDTH))
        {
            let mut bits = 0;
            for (offset, &cell) in cells.iter().enumerate() {
                nonempty += usize::from(cell != Cell::EMPTY);
                bits |= u64::from(cell.is_candidate()) << offset;
            }
            *word = bits.to_ne_bytes();
        }
        // A parent bit names a nonempty child word. Descending by the lowest
        // set bit preserves the scan's bucket order across every peel.
        for level in 1..layout.levels {
            let parent = layout.level(level);
            let (children, parents) = words.split_at_mut(parent.start);
            let children = &children[layout.level(level - 1)];
            for (word, group) in parents[..parent.len()]
                .iter_mut()
                .zip(children.chunks(WIDTH))
            {
                let mut bits = 0;
                for (offset, &child) in group.iter().enumerate() {
                    bits |= u64::from(child != [0; WORD_BYTES]) << offset;
                }
                *word = bits.to_ne_bytes();
            }
        }
        Ok(Self { layout, nonempty })
    }

    pub(crate) fn peel(
        &mut self,
        filter: &mut Ibf<'_>,
        scratch: &mut [u8],
    ) -> Result<Decode, Error> {
        let words = self.layout.words(scratch)?;
        let mut indices = [0; MAX_HASHES];
        while let Some(index) = self.layout.first(words) {
            if let Some(item) = filter.peel_at(index, &mut indices, |index, old, new| {
                self.nonempty -= usize::from(old != Cell::EMPTY);
                self.nonempty += usize::from(new != Cell::EMPTY);
                self.layout.set(words, index, new.is_candidate());
            })? {
                return Ok(item);
            }
            // A bad checksum or misplaced key cannot become a candidate
            // again unless another valid peel changes this bucket.
            self.layout.set(words, index, false);
        }
        Ok(if self.nonempty == 0 {
            Decode::Empty
        } else {
            Decode::Stalled
        })
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;
    use crate::ibf::{Key, Order};
    use std::vec;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Compares ordered signed results and checks that residual cells stall"
    )]
    fn indexed_peeling_preserves_order_and_stalled_residue() -> Result<(), Error> {
        let order = Order::Little;
        let mut cells = vec![Cell::EMPTY; 4097];
        let mut filter = Ibf::view(&mut cells, 3, order)?;
        let count = 48;
        for n in 1..=count as u64 {
            let key = Key(n.wrapping_mul(0x9e37_79b9_7f4a_7c15));
            if n % 2 == 0 {
                filter.insert(key)?;
            } else {
                filter.remove(key)?;
            }
        }
        let mut vacant = cells.iter_mut().filter(|cell| **cell == Cell::EMPTY);
        let invalid = vacant.next().ok_or(Error::InvalidInput)?;
        invalid.count = 1;
        invalid.hash_xor = !Key(0).checksum(order);
        vacant.next_back().ok_or(Error::InvalidInput)?.hash_xor = 1;

        let mut reference = cells.clone();
        let mut reference = Ibf::view(&mut reference, 3, order)?;
        let mut filter = Ibf::view(&mut cells, 3, order)?;
        let mut scratch = vec![0xff; bytes(filter.len() as u32)];
        let mut index = PeelIndex::start(&filter, &mut scratch)?;
        for _ in 0..count {
            let decoded = index.peel(&mut filter, &mut scratch)?;
            assert!(matches!(decoded, Decode::Item { .. }));
            assert_eq!(decoded, reference.peel()?);
        }
        assert_eq!(index.peel(&mut filter, &mut scratch)?, Decode::Stalled);
        assert_eq!(reference.peel()?, Decode::Stalled);
        assert_eq!(filter.cells(), reference.cells());
        Ok(())
    }
}
