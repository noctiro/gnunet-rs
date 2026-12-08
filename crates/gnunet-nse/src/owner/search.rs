//! Bounded proof computation with no access to service state or storage.

use super::{Error, ProofBlock, WorkBits, crypto};

#[cfg(test)]
mod tests;

/// One checked search slice. It carries only data needed by the hash worker.
#[derive(Debug)]
pub struct WorkBatch {
    pub(super) input: Input,
    pub(super) budget: u16,
}

#[derive(Debug, Eq, PartialEq)]
pub(super) struct Input {
    pub(super) key: [u8; 32],
    pub(super) bits: WorkBits,
    pub(super) counter: u64,
}

/// The outcome of evaluating these search inputs. It grants no state authority.
#[derive(Debug)]
pub struct CompletedWork {
    pub(super) input: Input,
    pub(super) outcome: Outcome,
}

#[derive(Debug)]
pub(super) enum Outcome {
    Found([u8; 8]),
    More(u64),
    Exhausted,
}

impl WorkBatch {
    /// Number of scratch blocks the original proof policy needs.
    #[must_use]
    pub const fn memory_blocks(&self) -> usize {
        self.input.bits.memory_blocks()
    }

    /// Try at most the checked budget. `active` may cancel before each hash.
    pub fn evaluate(
        self,
        memory: &mut [ProofBlock],
        mut active: impl FnMut() -> Result<(), Error>,
    ) -> Result<CompletedWork, Error> {
        let mut counter = self.input.counter;
        for _ in 0..self.budget {
            active()?;
            let raw = counter.to_be_bytes();
            if crypto::valid_proof(self.input.bits, &self.input.key, &raw, memory)? {
                return Ok(CompletedWork {
                    input: self.input,
                    outcome: Outcome::Found(raw),
                });
            }
            let Some(next) = counter.checked_add(1) else {
                return Ok(CompletedWork {
                    input: self.input,
                    outcome: Outcome::Exhausted,
                });
            };
            counter = next;
        }
        Ok(CompletedWork {
            input: self.input,
            outcome: Outcome::More(counter),
        })
    }
}
