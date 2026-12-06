//! Indexed bucket admission and allocation-free random walks.

use super::{PeerBloom, Plan, uniform};
use core::{mem::size_of, num::NonZeroUsize};
use gnunet_types::{Entropy, Error};

const WORD_BITS: usize = usize::BITS as usize;
// 64 stack bytes for original row positions. Larger rosters still stream.
const INLINE_WORDS: usize = 64 / size_of::<usize>();

#[cfg(test)]
mod tests;

pub(crate) const fn word_len(rows: usize) -> usize {
    rows.div_ceil(WORD_BITS)
}

pub(crate) fn mark(words: &mut [usize], index: usize) {
    words[index / WORD_BITS] |= 1 << (index % WORD_BITS);
}

#[cfg(feature = "alloc")]
pub(crate) fn marked(words: &[usize], index: usize) -> bool {
    words[index / WORD_BITS] & (1 << (index % WORD_BITS)) != 0
}

#[cfg(feature = "alloc")]
pub(crate) fn indices(words: &[usize]) -> impl Iterator<Item = usize> + '_ {
    words
        .iter()
        .copied()
        .enumerate()
        .flat_map(|(word, mut bits)| {
            core::iter::from_fn(move || {
                if bits == 0 {
                    return None;
                }
                let bit = bits.trailing_zeros() as usize;
                bits &= bits - 1;
                Some(word * WORD_BITS + bit)
            })
        })
}

/// A borrowed view of stable row positions. Admission visits each selected row
/// once in ascending position, so indexed lookup and streaming use the same order.
pub(crate) trait Roster {
    type Origin: Copy;

    fn slots(&self) -> usize;
    fn at(&self, index: usize) -> (Self::Origin, &[u8; 64]);
    fn admitted_indices(&self) -> impl Iterator<Item = usize> + '_;

    fn admitted(&self) -> impl Iterator<Item = (Self::Origin, &[u8; 64])> + '_ {
        self.admitted_indices().map(|index| self.at(index))
    }

    fn copy_admitted(&self, words: &mut [usize]) {
        words.fill(0);
        for index in self.admitted_indices() {
            mark(words, index);
        }
    }
}

pub(super) fn random_walk<R: Roster>(
    roster: &R,
    plan: &mut Plan<R::Origin>,
    count: usize,
    entropy: &mut impl Entropy,
) -> Result<(), Error> {
    let mut inline = [0; INLINE_WORDS];
    if let Some(words) = inline.get_mut(..word_len(roster.slots())) {
        roster.copy_admitted(words);
        for _ in 0..count {
            let eligible = prune(words, roster, &plan.bloom);
            let Some(bound) = NonZeroUsize::new(eligible) else {
                break;
            };
            let index = take_rank(words, uniform(entropy, bound)?).ok_or(Error::Conflict)?;
            let (origin, key) = roster.at(index);
            plan.push(origin, key);
        }
    } else {
        for _ in 0..count {
            let eligible = || {
                roster
                    .admitted()
                    .filter(|&(_, key)| !plan.bloom.contains_key(key))
            };
            let Some((origin, key)) = choose_uniform(eligible, entropy)? else {
                break;
            };
            plan.push(origin, key);
        }
    }
    Ok(())
}

// Bloom bits only accumulate, so an excluded row cannot become eligible again.
fn prune(words: &mut [usize], roster: &impl Roster, visited: &PeerBloom) -> usize {
    let mut count = 0;
    for (word_index, word) in words.iter_mut().enumerate() {
        let mut pending = *word;
        while pending != 0 {
            let bit = pending.trailing_zeros() as usize;
            let (_, key) = roster.at(word_index * WORD_BITS + bit);
            if visited.contains_key(key) {
                *word &= !(1 << bit);
            }
            pending &= pending - 1;
        }
        count += word.count_ones() as usize;
    }
    count
}

fn take_rank(words: &mut [usize], mut rank: usize) -> Option<usize> {
    for (word_index, word) in words.iter_mut().enumerate() {
        let count = word.count_ones() as usize;
        if rank >= count {
            rank -= count;
            continue;
        }
        let mut suffix = *word;
        for _ in 0..rank {
            suffix &= suffix - 1;
        }
        let bit = suffix.trailing_zeros() as usize;
        *word &= !(1 << bit);
        return Some(word_index * WORD_BITS + bit);
    }
    None
}

// Counting and selecting from the same order avoids an entropy call per peer.
fn choose_uniform<I: Iterator>(
    eligible: impl Fn() -> I,
    entropy: &mut impl Entropy,
) -> Result<Option<I::Item>, Error> {
    let mut candidates = eligible();
    let Some(first) = candidates.next() else {
        return Ok(None);
    };
    let count = NonZeroUsize::MIN
        .checked_add(candidates.count())
        .ok_or(Error::Overflow)?;
    let index = uniform(entropy, count)?;
    if index == 0 {
        return Ok(Some(first));
    }
    eligible().nth(index).map(Some).ok_or(Error::Conflict)
}
