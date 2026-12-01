use super::reserved;
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_crypto::hash512;
use gnunet_types::Error;

type ResultHash = [u8; 64];
pub(super) const RESULT_HASH_BYTES: usize = size_of::<ResultHash>();

// Keep small batches reusable; retire excess storage as larger queues drain.
const REUSABLE_QUEUE_BYTES: usize = 2 * 1024;

pub(super) fn reclaim_queue<T>(rows: &mut VecDeque<T>) {
    let cap = rows.capacity();
    let len = rows.len();
    if len > cap / 4 || cap.saturating_mul(size_of::<T>()) <= REUSABLE_QUEUE_BYTES {
        return;
    }
    let mut compact = VecDeque::new();
    if len == 0 {
        *rows = compact;
    } else if compact.try_reserve_exact(len * 2).is_ok() {
        compact.append(rows);
        *rows = compact;
    }
}

pub(super) struct SourceBudget {
    limit: usize,
    used: usize,
}

impl SourceBudget {
    pub(super) const fn new(limit: usize) -> Self {
        Self { limit, used: 0 }
    }

    pub(super) const fn used(&self) -> usize {
        self.used
    }

    pub(super) const fn remaining(&self) -> usize {
        self.limit - self.used
    }

    pub(super) fn check(&self, bytes: usize) -> Result<(), Error> {
        if bytes > self.remaining() {
            return Err(Error::Capacity);
        }
        Ok(())
    }

    pub(super) fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        self.check(bytes)?;
        self.charge_reserved(bytes);
        Ok(())
    }

    pub(super) fn charge_reserved(&mut self, bytes: usize) {
        debug_assert!(
            bytes <= self.remaining(),
            "a reserved source must fit its budget"
        );
        self.used += bytes;
    }

    pub(super) fn release(&mut self, bytes: usize) {
        self.used -= bytes;
    }
}

#[derive(Clone, Copy)]
pub(super) enum ResultHistory {
    Untracked,
    Remembered,
    Duplicate,
}

#[derive(Default)]
pub(super) struct KnownResults {
    hashes: Vec<ResultHash>,
    // Prefix already issued or obtained as results on the current MQ.
    offered: usize,
}

impl KnownResults {
    pub(super) fn retained_bytes(&self) -> usize {
        self.hashes.capacity() * RESULT_HASH_BYTES
    }

    pub(super) fn pending(&self) -> &[ResultHash] {
        &self.hashes[self.offered..]
    }

    pub(super) fn mark_offered(&mut self, count: usize) {
        self.offered += count;
    }

    pub(super) fn reset_offered(&mut self) {
        self.offered = 0;
    }

    fn capacity_bound(&self, limit: usize, budget: &SourceBudget) -> usize {
        limit.min(self.hashes.capacity() + budget.remaining() / RESULT_HASH_BYTES)
    }

    fn reserve(
        &mut self,
        required: usize,
        bound: usize,
        budget: &mut SourceBudget,
    ) -> Result<(), Error> {
        if required > bound {
            return Err(Error::Capacity);
        }
        let previous = self.hashes.capacity();
        if required <= previous {
            return Ok(());
        }
        let target = required.max(previous.saturating_mul(2)).min(bound);
        // Measure the replacement before changing the original allocation or its charge.
        let mut replacement = reserved(target)?;
        let capacity = replacement.capacity();
        if capacity > bound {
            return Err(Error::Capacity);
        }
        budget.charge((capacity - previous) * RESULT_HASH_BYTES)?;
        replacement.extend_from_slice(&self.hashes);
        self.hashes = replacement;
        Ok(())
    }

    pub(super) fn add(
        &mut self,
        hashes: &[ResultHash],
        limit: usize,
        budget: &mut SourceBudget,
    ) -> Result<(), Error> {
        let bound = self.capacity_bound(limit, budget);
        let mut required = self.hashes.len();
        for (i, hash) in hashes.iter().enumerate() {
            if !self.hashes.contains(hash) && !hashes[..i].contains(hash) {
                if required >= bound {
                    return Err(Error::Capacity);
                }
                required += 1;
            }
        }
        if required == self.hashes.len() {
            return Ok(());
        }
        self.reserve(required, bound, budget)?;
        for hash in hashes {
            if !self.hashes.contains(hash) {
                self.hashes.push(*hash);
            }
        }
        Ok(())
    }

    pub(super) fn observe(
        &mut self,
        payload: &[u8],
        limit: usize,
        budget: &mut SourceBudget,
    ) -> ResultHistory {
        let bound = self.capacity_bound(limit, budget);
        if bound == 0 {
            return ResultHistory::Untracked;
        }
        let hash = hash512(payload);
        if self.hashes.contains(&hash) {
            return ResultHistory::Duplicate;
        }
        let len = self.hashes.len();
        if len >= bound || self.reserve(len + 1, bound, budget).is_err() {
            return ResultHistory::Untracked;
        }
        self.hashes.push(hash);
        if self.offered == len {
            self.offered += 1;
        }
        ResultHistory::Remembered
    }
}
