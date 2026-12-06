//! Schedule durable withdrawal retirement on the service's existing writer.

use super::{Error, Event, Server};
use gnunet_types::Error as Fault;
use std::time::Duration;
use tokio::time::Instant;

// A retained snapshot can temporarily consume the next image's credit. This
// wake lets releases make progress without polling the memory budget in a loop.
const CAPACITY_RETRY: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(super) struct Retirement {
    retry_at: Option<Instant>,
    yield_to_clients: bool,
}

impl Server<'_> {
    fn retirement_target(&self) -> Option<u64> {
        if self.shutdown.is_some() || !self.mutation_available() {
            return None;
        }
        self.core
            .next_withdrawal_retirement()
            .map(std::num::NonZeroU64::get)
            .filter(|deadline| *deadline != u64::MAX)
    }

    pub(super) fn retirement_wake(&self, now: u64) -> Option<Instant> {
        let wait = self.retirement_target()?.saturating_sub(now);
        let wake = Instant::now().checked_add(Duration::from_micros(wait))?;
        Some(
            self.retirement
                .retry_at
                .map_or(wake, |retry| wake.max(retry)),
        )
    }

    pub(super) fn retire_withdrawals(
        &mut self,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Error> {
        if self
            .retirement_target()
            .is_none_or(|deadline| deadline > now)
            || self
                .retirement
                .retry_at
                .is_some_and(|retry| Instant::now() < retry)
        {
            return Ok(false);
        }
        // The worker completion and retirement share one turn order. Give
        // client writes a chance to acquire the writer between retirement batches.
        if std::mem::take(&mut self.retirement.yield_to_clients) {
            return Ok(false);
        }
        match self.core.retire_withdrawals(now) {
            Ok(Some(transaction)) => {
                self.submit_mutation(transaction, None, observe)?;
                self.retirement = Retirement {
                    retry_at: None,
                    yield_to_clients: true,
                };
                Ok(true)
            }
            Ok(None) => Ok(false),
            Err(Fault::Capacity) => {
                self.retirement.retry_at = Some(self.deadline(CAPACITY_RETRY)?);
                Ok(false)
            }
            Err(other) => Err(other.into()),
        }
    }
}
