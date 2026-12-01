//! System entropy for DNSSTUB admission across native transports.

use crate::HostError;
use gnunet_dnsstub::{Admission, HeapDnsStub, RequestId};
use gnunet_types::{Error, MonoInstant};
use std::ops::Range;

const WORD_BYTES: usize = size_of::<u32>();
// Fit one getentropy call on platforms that limit it to 256 bytes.
const BATCH_WORDS: usize = 256 / WORD_BYTES;

struct ProbeWords {
    bytes: [[u8; WORD_BYTES]; BATCH_WORDS],
    unread: Range<usize>,
    batch: usize,
    failure: Option<getrandom::Error>,
}

impl ProbeWords {
    fn new() -> Self {
        Self {
            bytes: [[0; WORD_BYTES]; BATCH_WORDS],
            unread: 0..0,
            batch: 1,
            failure: None,
        }
    }

    fn draw(
        &mut self,
        fill: &mut impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<u32, getrandom::Error> {
        let index = match self.unread.next() {
            Some(index) => index,
            None => {
                fill(self.bytes[..self.batch].as_flattened_mut())?;
                self.unread = 1..self.batch;
                // The first probe needs one word; only longer runs prefetch.
                self.batch = (self.batch * 4).min(BATCH_WORDS);
                0
            }
        };
        Ok(u32::from_ne_bytes(self.bytes[index]))
    }

    fn index(
        &mut self,
        bound: u32,
        fill: &mut impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<u32, Error> {
        unbiased_with(bound, || self.draw(fill)).map_err(|error| {
            self.failure = Some(error);
            Error::Io
        })
    }

    fn outcome<T>(&mut self, result: Result<T, Error>) -> Result<T, HostError> {
        match self.failure.take() {
            Some(error) => Err(HostError::Entropy(error)),
            None => result.map_err(Into::into),
        }
    }
}

fn unbiased_with(
    bound: u32,
    mut draw: impl FnMut() -> Result<u32, getrandom::Error>,
) -> Result<u32, getrandom::Error> {
    // The core supplies a nonzero, validated slot count.
    let threshold = bound.wrapping_neg() % bound;
    loop {
        let value = draw()?;
        if value >= threshold {
            return Ok(value % bound);
        }
    }
}

/// Admit a query to a caller-owned DNSSTUB using operating-system entropy.
/// The caller still drives all socket and retry effects.
///
/// # Errors
/// Returns the original DNSSTUB refusal or entropy failure without retiring a
/// request or changing its retry state.
pub fn resolve_with_system_entropy<const R: usize, const N: usize, const S: usize>(
    core: &mut HeapDnsStub<R, N, S>,
    query: &[u8],
    now: MonoInstant,
) -> Result<Admission, HostError> {
    resolve_with(core, query, now, getrandom::fill)
}

/// Admit a query into a reusable vacancy using operating-system entropy.
///
/// # Errors
/// Preserves a temporary DNSSTUB capacity wait or another admission failure
/// without replacing a live request or changing its retry state.
pub fn resolve_vacant_with_system_entropy<const R: usize, const N: usize, const S: usize>(
    core: &mut HeapDnsStub<R, N, S>,
    query: &[u8],
    now: MonoInstant,
) -> Result<RequestId, HostError> {
    let mut words = ProbeWords::new();
    let result = core.resolve_vacant(query, now, |bound| words.index(bound, &mut getrandom::fill));
    words.outcome(result)
}

fn resolve_with<const R: usize, const N: usize, const S: usize>(
    core: &mut HeapDnsStub<R, N, S>,
    query: &[u8],
    now: MonoInstant,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Admission, HostError> {
    let mut words = ProbeWords::new();
    let result = core.resolve(query, now, |bound| words.index(bound, &mut fill));
    words.outcome(result)
}

#[cfg(test)]
mod tests;
