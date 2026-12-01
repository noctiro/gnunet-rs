//! Compact decryption work indexed by resident history slot.

use crate::{Error, MessagePhase, state::Node, wire::envelope::Kind};
use alloc::vec::Vec;
use core::mem::size_of;
use gnunet_types::Error as Fault;

const WORD_BITS: usize = u64::BITS as usize;

#[derive(Clone, Copy, Default)]
pub(super) struct Word {
    private: u64,
    secret: u64,
    ready: u64,
}

#[derive(Clone, Copy)]
pub(super) enum Ciphertext {
    Private,
    Secret,
}

impl Ciphertext {
    pub(super) fn pending(node: &Node) -> Option<Self> {
        if node.phase != MessagePhase::AwaitingEpoch
            || node.auth.is_none()
            || node.frame.as_ref().is_none_or(|frame| !frame.is_resident())
            || node.plaintext.is_some()
        {
            return None;
        }
        match node.kind {
            Kind::PRIVATE => Some(Self::Private),
            Kind::SECRET => Some(Self::Secret),
            _ => None,
        }
    }
}

#[derive(Default)]
pub(crate) struct DecryptionQueue {
    words: Vec<Word>,
    cursor: usize,
    ready: usize,
}

impl DecryptionQueue {
    pub(super) fn bytes(&self) -> usize {
        self.words.capacity() * size_of::<Word>()
    }

    pub(super) fn bytes_for(&self, slots: usize) -> usize {
        self.bytes()
            .max(slots.div_ceil(WORD_BITS) * size_of::<Word>())
    }

    pub(super) fn extend_for(&self, slots: usize) -> Result<Option<Vec<Word>>, Error> {
        let count = slots.div_ceil(WORD_BITS);
        if count <= self.words.len() {
            return Ok(None);
        }
        let mut words = Vec::new();
        words
            .try_reserve_exact(count)
            .map_err(|_| Fault::Capacity)?;
        words.extend_from_slice(&self.words);
        words.resize(words.capacity(), Word::default());
        Ok(Some(words))
    }

    pub(super) fn install_words(&mut self, words: Vec<Word>) {
        self.words = words;
    }

    pub(super) const fn has_ready(&self) -> bool {
        self.ready != 0
    }

    pub(super) fn update(&mut self, index: usize, pending: Option<Ciphertext>) {
        let word = &mut self.words[index / WORD_BITS];
        let bit = 1 << (index % WORD_BITS);
        let was_pending = (word.private | word.secret) & bit != 0;
        word.private &= !bit;
        word.secret &= !bit;
        match pending {
            Some(Ciphertext::Private) => word.private |= bit,
            Some(Ciphertext::Secret) => word.secret |= bit,
            None => {
                if word.ready & bit != 0 {
                    word.ready &= !bit;
                    self.ready -= 1;
                }
                return;
            }
        }
        if !was_pending {
            word.ready |= bit;
            self.ready += 1;
        }
    }

    pub(super) fn requeue(&mut self, index: usize) {
        let word = &mut self.words[index / WORD_BITS];
        let bit = 1 << (index % WORD_BITS);
        if (word.private | word.secret) & bit != 0 && word.ready & bit == 0 {
            word.ready |= bit;
            self.ready += 1;
        }
    }

    pub(crate) fn wake_private(&mut self) {
        for word in &mut self.words {
            self.ready += (word.private & !word.ready).count_ones() as usize;
            word.ready |= word.private;
        }
    }

    pub(super) fn wake_secret(&mut self, matches_epoch: impl Fn(usize) -> bool) {
        for (index, word) in self.words.iter_mut().enumerate() {
            let mut blocked = word.secret & !word.ready;
            while blocked != 0 {
                let offset = blocked.trailing_zeros() as usize;
                let bit = 1 << offset;
                blocked &= !bit;
                if matches_epoch(index * WORD_BITS + offset) {
                    word.ready |= bit;
                    self.ready += 1;
                }
            }
        }
    }

    pub(super) fn next(&mut self) -> Option<usize> {
        if !self.has_ready() {
            return None;
        }
        let start = self.cursor / WORD_BITS;
        let mask = u64::MAX << (self.cursor % WORD_BITS);
        let (word, bits) = self
            .words
            .iter()
            .enumerate()
            .skip(start)
            .map(|(i, word)| {
                (
                    i,
                    if i == start {
                        word.ready & mask
                    } else {
                        word.ready
                    },
                )
            })
            .find(|(_, bits)| *bits != 0)
            .or_else(|| {
                self.words
                    .get(..=start)
                    .unwrap_or(&self.words)
                    .iter()
                    .enumerate()
                    .find_map(|(i, word)| (word.ready != 0).then_some((i, word.ready)))
            })?;
        let offset = bits.trailing_zeros() as usize;
        let index = word * WORD_BITS + offset;
        self.words[word].ready &= !(1 << offset);
        self.ready -= 1;
        self.cursor = index + 1;
        Some(index)
    }
}
