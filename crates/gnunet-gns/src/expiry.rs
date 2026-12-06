//! Retain expiry observations for exact authenticated GNS contents.

use crate::Error;
use core::num::NonZeroU64;
use gnunet_gnscrypto::{OpenedRecords, VerifiedBlock};

#[cfg(feature = "alloc")]
mod checkpoint;
mod table;
#[cfg(feature = "alloc")]
pub(super) use checkpoint::{Dependencies, DependencyTarget, History, HistorySource, RefreshProof};
pub(super) use table::Witness;
use table::{Placement, Probe};

/// Distinguish the raw sample for these bytes from this query's floor. A
/// receipt for an unrelated block (or a miss) can only raise the latter.
#[derive(Clone, Copy)]
pub(super) struct Time {
    received: u64,
    floor: u64,
}

impl Time {
    pub(super) const fn new(received: u64, floor: u64) -> Self {
        Self { received, floor }
    }
}

enum Evidence {
    #[cfg(feature = "alloc")]
    Retained(usize),
    Observed {
        placement: Placement,
        witness: Witness,
    },
}

struct Opening<'buf> {
    records: Option<OpenedRecords<'buf>>,
    evidence: Option<Evidence>,
}

/// Stage any observation before the owner decides whether it can retain it.
/// Witnesses only affect exact authenticated contents and never change clocks.
fn evaluate<'buf>(
    history: &[Option<Witness>],
    block: &VerifiedBlock<'_>,
    time: Time,
    plain: &'buf mut [u8],
) -> Result<Opening<'buf>, Error> {
    let wire = block.block();
    let expiration = wire.expiration()?;
    let probe = Probe::find(history, wire, expiration)?;
    let known = probe.as_ref().map_or(0, Probe::known);
    let baseline = time.received.max(time.floor);
    let effective = baseline.max(known);
    let (records, expired_through) = if expiration < effective {
        (None, (expiration < time.received).then_some(expiration))
    } else {
        let opened = block.open_at(time.received, plain)?;
        let expired = opened.expired_through();
        (Some(opened.with_minimum_time(effective)), expired)
    };
    let evidence = probe.and_then(|probe| {
        // Absolute expiration remains valid at equality. Only an expiration
        // strictly before receipt contributes to expired_through.
        if let Some(first_expired) = expired_through.and_then(|time| NonZeroU64::new(time + 1))
            && first_expired.get() > known
        {
            let (placement, witness) = probe.observe(wire, first_expired);
            return Some(Evidence::Observed { placement, witness });
        }
        #[cfg(feature = "alloc")]
        if known > baseline || expired_through.is_some() {
            return probe.matched_index().map(Evidence::Retained);
        }
        None
    });
    Ok(Opening { records, evidence })
}

pub(super) fn open<'buf>(
    history: &mut [Option<Witness>],
    block: &VerifiedBlock<'_>,
    time: Time,
    plain: &'buf mut [u8],
) -> Result<OpenedRecords<'buf>, Error> {
    let opening = evaluate(history, block, time, plain)?;
    if let Some(Evidence::Observed { placement, witness }) = opening.evidence
        && let Some(index) = placement.select(history, |_| true)
    {
        history[index] = Some(witness);
    }
    opening.records.ok_or(Error::Timeout)
}
