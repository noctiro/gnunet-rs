//! Outgoing wire timestamps backed by the colocated Journal's writer fence.
use crate::peerstore::Journal;
use gnunet_transport::monotime::Span;
use gnunet_transport_ipc_host::{Server, clock::Clock};
use gnunet_types::Error;
use std::num::NonZeroU64;
use tokio::time::Instant;

mod dv;
pub(crate) use dv::{DvCommit, DvRequest, DvScope, reserve_dv};

// Certificates renew infrequently. Sender ranges use a longer horizon to
// avoid syncing the journal on every active peer's next wire timestamp.
const ADDRESS_RESERVATION_SIZE: NonZeroU64 = NonZeroU64::new(1_000_000).unwrap();
const SENDER_RESERVATION_SIZE: NonZeroU64 = NonZeroU64::new(300_000_000).unwrap();

/// A move-only successful commit bound to its original consumer. A checked
/// `Span` by itself carries no proof that the Journal published its highwater.
struct CommittedRange<O> {
    original: O,
    span: Span,
}

fn reserve<O>(
    journal: &mut Journal,
    original: O,
    minimum: u64,
    count: NonZeroU64,
) -> Result<CommittedRange<O>, Error> {
    // A synchronous Unknown retains the original transaction in the Journal
    // for recovery. Even if recovery confirms the write, that interval stays
    // consumed in the highwater and never becomes an issuance receipt here.
    let (first, last) = journal.reserve_monotime(minimum, count.get())?;
    Ok(CommittedRange {
        original,
        span: Span::checked(first, last)?,
    })
}

struct AddressCertificate;

/// The part of the journal highwater reserved for address certificates. FLOW
/// owns its own disjoint interval, allocated by the same Journal.
#[derive(Default)]
pub(crate) struct AddressStamps {
    last_issued: u64,
    upper: u64,
}

impl AddressStamps {
    pub(crate) fn next(&mut self, journal: &mut Journal, now: u64) -> Result<u64, Error> {
        let minimum = now.max(self.last_issued.checked_add(1).ok_or(Error::Overflow)?);
        if minimum <= self.upper {
            journal.verify_ready()?;
            self.last_issued = minimum;
        } else {
            let CommittedRange { span, .. } = reserve(
                journal,
                AddressCertificate,
                minimum,
                ADDRESS_RESERVATION_SIZE,
            )?;
            self.last_issued = span.first();
            self.upper = span.last();
        }
        Ok(self.last_issued)
    }
}

/// Drive the exact original FLOW demand while the active server is borrowed.
/// The synchronous Journal either commits its original transaction or keeps
/// an unknown outcome fenced for recovery; it never lends tentative values.
pub(crate) fn advance_flow(
    server: &mut Server,
    journal: &mut Journal,
    clock: &mut Clock,
) -> Result<(), Error> {
    let Some(demand) = server.monotime_demand().cloned() else {
        return Ok(());
    };
    let hard = clock.native_bound(demand.until())?;
    if Instant::now() >= hard {
        server.retire_monotime(demand.id())?;
        return Ok(());
    }
    let times = clock.sample()?;
    if !demand.live(times) {
        server.retire_monotime(demand.id())?;
        return Ok(());
    }
    let CommittedRange {
        original: demand,
        span,
    } = match reserve(
        journal,
        demand,
        times.absolute().as_micros(),
        SENDER_RESERVATION_SIZE,
    ) {
        Ok(committed) => committed,
        Err(Error::WouldBlock) => return Ok(()),
        Err(error) => return Err(error),
    };
    let install = if Instant::now() >= hard {
        Err(Error::Deadline)
    } else {
        clock.sample().and_then(|now| {
            if Instant::now() >= hard {
                return Err(Error::Deadline);
            }
            server.supply_monotime(demand.id(), span, now)
        })
    };
    if let Err(error) = install {
        server.burn_monotime(demand.id(), span)?;
        if error != Error::Deadline {
            return Err(error);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
