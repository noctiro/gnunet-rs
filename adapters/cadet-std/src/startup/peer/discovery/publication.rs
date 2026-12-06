//! One pending CADET PUT, driven by the current verified PILS announcement.
use super::{HELLO, HELLO_OPTIONS, dht, peer_key};
use gnunet_pils::client::Announcement;
use gnunet_types::{AbsoluteTime, Error};
use std::time::Duration;
use tokio::time::Instant;

#[cfg(test)]
mod tests;

// The official CADET HELLO update coalesces address changes for 100 ms and
// never schedules a periodic reannouncement less than one second after a PUT.
const CHANGE_DELAY: Duration = Duration::from_millis(100);
const MIN_INTERVAL: Duration = Duration::from_secs(1);

#[derive(Debug, Default)]
pub(super) struct Report {
    written: u64,
    lost: u64,
    too_large: u64,
}

struct Schedule {
    revision: u64,
    hard: Option<Instant>,
    next: Option<Instant>,
}

struct Pending<'dht> {
    operation: dht::OperationId<'dht>,
    hard: Instant,
    expiration: AbsoluteTime,
}

pub(super) struct Publisher<'dht> {
    interval: Duration,
    write_timeout: Duration,
    max_payload: usize,
    schedule: Option<Schedule>,
    pending: Option<Pending<'dht>>,
}

impl<'dht> Publisher<'dht> {
    pub(super) const fn new(
        interval: Duration,
        write_timeout: Duration,
        max_payload: usize,
    ) -> Self {
        Self {
            interval,
            write_timeout,
            max_payload,
            schedule: None,
            pending: None,
        }
    }

    /// Reconcile the original source before admitting any write. Return true
    /// when an issued stale frame requires retiring the shared DHT stream.
    pub(super) fn maintain(
        &mut self,
        client: &mut dht::Client<'dht>,
        source: Option<Announcement<'_, '_>>,
        now: AbsoluteTime,
        native: Instant,
        replication: u32,
        report: &mut Report,
    ) -> Result<bool, dht::Error> {
        if self.refresh(client, source, now, native)? {
            return Ok(true);
        }
        self.submit(client, source, now, native, replication, report)?;
        Ok(false)
    }

    /// Never renew the native bound for the same revision.
    fn refresh(
        &mut self,
        client: &mut dht::Client<'dht>,
        source: Option<Announcement<'_, '_>>,
        now: AbsoluteTime,
        native: Instant,
    ) -> Result<bool, dht::Error> {
        let observed = source.map(|source| source.identity());
        let changed = self.schedule.as_ref().map(|state| state.revision)
            != observed.map(|identity| identity.revision());
        if changed {
            self.schedule = observed
                .map(|identity| {
                    let remaining = remaining(identity.expiration(), now);
                    Ok::<_, Error>(Schedule {
                        revision: identity.revision(),
                        hard: native.checked_add(remaining),
                        next: Some(native.checked_add(CHANGE_DELAY).ok_or(Error::Overflow)?),
                    })
                })
                .transpose()?;
        }
        let mut expired = false;
        if let Some(state) = &mut self.schedule {
            expired = observed.is_some_and(|identity| identity.expiration() <= now)
                || state.hard.is_some_and(|hard| native >= hard);
            if expired {
                state.next = None;
            }
        }
        if let Some(pending) = &self.pending
            && (changed || expired || native >= pending.hard)
        {
            match client.cancel(pending.operation)? {
                dht::Cancel::BeforeIssue => self.pending = None,
                dht::Cancel::Draining => return Ok(true),
            }
        }
        Ok(false)
    }

    fn submit(
        &mut self,
        client: &mut dht::Client<'dht>,
        source: Option<Announcement<'_, '_>>,
        now: AbsoluteTime,
        native: Instant,
        replication: u32,
        report: &mut Report,
    ) -> Result<(), dht::Error> {
        let (Some(state), Some(source)) = (&mut self.schedule, source) else {
            return Ok(());
        };
        if self.pending.is_some()
            || client.epoch().is_none()
            || state.next.is_none_or(|next| native < next)
            || state.hard.is_some_and(|hard| native >= hard)
        {
            return Ok(());
        }
        let identity = source.identity();
        let payload = source.block();
        if payload.len() > self.max_payload {
            state.next = None;
            report.too_large = report.too_large.saturating_add(1);
            return Ok(());
        }
        let remaining = remaining(identity.expiration(), now);
        let hard = native
            .checked_add(self.write_timeout.min(remaining))
            .ok_or(Error::Overflow)?;
        let hard = state.hard.map_or(hard, |expires| expires.min(hard));
        let delay = self.interval.min(remaining).max(MIN_INTERVAL);
        let next = native.checked_add(delay);
        let operation = client.put(dht::ipc::Put {
            block_type: HELLO,
            options: HELLO_OPTIONS,
            replication,
            expiration: identity.expiration(),
            key: &peer_key(identity.peer().as_bytes()),
            payload,
        })?;
        state.next = next;
        self.pending = Some(Pending {
            operation,
            hard,
            expiration: identity.expiration(),
        });
        Ok(())
    }

    /// Next maintenance wake and whether publication has native IO to drive.
    pub(super) fn wake(&self, connected: bool) -> (Option<Instant>, bool) {
        if let Some(pending) = &self.pending {
            return (Some(pending.hard), true);
        }
        let Some(state) = &self.schedule else {
            return (None, false);
        };
        let Some(next) = state.next else {
            return (None, false);
        };
        let due = Instant::now() >= next;
        let target = (connected || !due).then_some(next);
        (target.into_iter().chain(state.hard).min(), due)
    }

    pub(super) fn pending_expiration(&self) -> Option<AbsoluteTime> {
        self.pending.as_ref().map(|pending| pending.expiration)
    }

    pub(super) fn complete(
        &mut self,
        completion: dht::Completion<'dht>,
        report: &mut Report,
    ) -> Result<(), Error> {
        if self
            .pending
            .as_ref()
            .is_none_or(|pending| pending.operation != completion.operation)
        {
            return Err(Error::StaleGeneration);
        }
        self.pending = None;
        match completion.outcome {
            dht::Outcome::Written | dht::Outcome::CanceledWritten => {
                report.written = report.written.saturating_add(1);
            }
            dht::Outcome::Lost | dht::Outcome::CanceledLost => {
                report.lost = report.lost.saturating_add(1);
                if completion.outcome == dht::Outcome::Lost
                    && let Some(next) = self.schedule.as_mut().and_then(|state| state.next.as_mut())
                {
                    let retry = Instant::now()
                        .checked_add(MIN_INTERVAL)
                        .ok_or(Error::Overflow)?;
                    *next = (*next).min(retry);
                }
            }
        }
        Ok(())
    }
}

fn remaining(expiration: AbsoluteTime, now: AbsoluteTime) -> Duration {
    Duration::from_micros(expiration.as_micros().saturating_sub(now.as_micros()))
}
