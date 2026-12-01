//! Recipient masks for the current HELLO windows.

use crate::MAX_PEERS;
use alloc::vec::Vec;
use gnunet_resources::{PackedSlot, try_reserve_bounded};
use gnunet_types::Error;

const WORD_BITS: usize = u64::BITS as usize;
const MAX_WORDS: usize = MAX_PEERS.div_ceil(WORD_BITS);
const _: () = assert!(MAX_WORDS < WORD_BITS);

pub(super) struct Sources {
    words: [u64; MAX_WORDS],
    present: u64,
}

impl Sources {
    pub(super) const fn new() -> Self {
        Self {
            words: [0; MAX_WORDS],
            present: 0,
        }
    }

    pub(super) fn insert(&mut self, slot: PackedSlot) {
        let slot = slot.offset();
        let word = slot / WORD_BITS;
        self.words[word] |= bit(slot);
        self.present |= 1 << word;
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.present == 0
    }
}

const fn bit(slot: usize) -> u64 {
    1 << (slot % WORD_BITS)
}

fn set_words(mut present: u64) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if present == 0 {
            return None;
        }
        let word = present.trailing_zeros() as usize;
        present &= present - 1;
        Some(word)
    })
}

/// One word lives with the peer. Wider masks grow only when preparing a send
/// to this recipient; recording a real whole write cannot allocate.
#[derive(Default)]
pub(super) struct Sent {
    first: u64,
    rest: Vec<u64>,
}

impl Sent {
    pub(super) fn retained_bytes(&self) -> usize {
        self.rest.capacity() * size_of::<u64>()
    }

    pub(super) fn prepare(&mut self, source: PackedSlot, peers: usize) -> Result<(), Error> {
        let words = source.offset() / WORD_BITS;
        if words > self.rest.len() {
            let limit = peers.div_ceil(WORD_BITS) - 1;
            let additional = words - self.rest.len();
            try_reserve_bounded(&mut self.rest, limit, additional)?;
            self.rest.resize(words, 0);
        }
        Ok(())
    }

    pub(super) fn clear_source(&mut self, source: PackedSlot) {
        let source = source.offset();
        let word = source / WORD_BITS;
        if word == 0 {
            self.first &= !bit(source);
        } else if let Some(sent) = self.rest.get_mut(word - 1) {
            *sent &= !bit(source);
        }
    }

    pub(super) fn clear_sources(&mut self, sources: &Sources) {
        self.first &= !sources.words[0];
        let len = self.rest.len();
        for word in set_words(sources.present & !1).take_while(|word| *word <= len) {
            self.rest[word - 1] &= !sources.words[word];
        }
    }

    pub(super) fn mark(&mut self, source: PackedSlot) {
        let source = source.offset();
        let word = source / WORD_BITS;
        if word == 0 {
            self.first |= bit(source);
        } else {
            self.rest[word - 1] |= bit(source);
        }
    }

    /// Find the first eligible source in slot order, starting at the recipient's cursor.
    pub(super) fn next_source(
        &self,
        recipient: PackedSlot,
        from: usize,
        sources: &Sources,
    ) -> Option<PackedSlot> {
        let recipient = recipient.offset();
        let own_word = recipient / WORD_BITS;
        let ready = |word: usize| {
            let own = if word == own_word { bit(recipient) } else { 0 };
            let sent = if word == 0 {
                self.first
            } else {
                self.rest.get(word - 1).copied().unwrap_or(0)
            };
            sources.words[word] & !(sent | own)
        };
        let locate = |word, bits: u64| {
            if bits == 0 {
                None
            } else {
                PackedSlot::from_offset(word * WORD_BITS + bits.trailing_zeros() as usize)
            }
        };
        let first = from / WORD_BITS;
        let first_word = 1 << first;
        let before = first_word - 1;
        let mask = u64::MAX << (from % WORD_BITS);
        let edge = if sources.present & first_word != 0 {
            ready(first)
        } else {
            0
        };
        locate(first, edge & mask)
            .or_else(|| {
                set_words(sources.present & !(before | first_word))
                    .chain(set_words(sources.present & before))
                    .find_map(|word| locate(word, ready(word)))
            })
            .or_else(|| locate(first, edge & !mask))
    }
}
