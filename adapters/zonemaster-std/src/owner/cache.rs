//! NAMECACHE writes and same-connection readback for paired publications.

use super::*;

#[derive(Default, PartialEq, Eq)]
pub(super) enum Connection {
    #[default]
    Polling,
    TransportRetry,
    Unavailable,
}

impl<'id> Owner<'id, '_> {
    fn cache_completed(&mut self, c: namecache::Completion<'id>) -> Result<Event, Failure> {
        let dependency_timeout = self.cache_connection == Connection::TransportRetry
            && c.epoch.is_none()
            && matches!(
                c.outcome,
                namecache::Outcome::Local {
                    reason: namecache::LocalReason::Deadline,
                    submission: namecache::Submission::Unsent,
                }
            );
        let Some(row) = self
            .jobs
            .iter_mut()
            .find(|row| row.cache == Some(c.operation))
        else {
            return Ok(Event::Activity);
        };
        row.cache = None;
        let job = row.job;
        let bounds = row.bounds;
        if row.cancelled || self.core.cancelled(job)? {
            self.core.cancel(job)?;
            self.core.cache_failed(job)?;
            return Ok(Event::Activity);
        }
        if dependency_timeout {
            self.core.cache_failed(job)?;
            self.reconcile_publications()?;
            return Ok(Event::Activity);
        }
        if Instant::now() >= bounds.hard {
            self.core.cancel(job)?;
            self.core.cache_failed(job)?;
            return Ok(Event::Activity);
        }
        match c.outcome {
            namecache::Outcome::Cache(1) => {
                let Some(query) = self.core.cache_stored(job)? else {
                    return Ok(Event::Submitted);
                };
                let cache = self.cache.as_mut().ok_or(Fault::Unavailable)?;
                if c.epoch.is_some() && c.epoch == cache.epoch() {
                    match cache.lookup(&query, bounds.expires) {
                        Ok(operation) => {
                            row.cache = Some(operation);
                            return Ok(Event::Admitted);
                        }
                        Err(error) => self.failure(error.into()),
                    }
                } else {
                    self.failure(Fault::Stale.into());
                }
                self.core.cache_failed(job)?;
            }
            namecache::Outcome::Lookup(block) => {
                if self
                    .core
                    .cache_readback(job, block.as_ref().map(namecache::Block::bytes))?
                {
                    return Ok(Event::Submitted);
                }
                self.failure(
                    format!("zonemaster NAMECACHE readback differed for job {job:?}").into(),
                );
            }
            outcome => {
                self.core.cache_failed(job)?;
                self.failure(
                    format!("zonemaster original NAMECACHE job {job:?} result: {outcome:?}").into(),
                );
            }
        }
        Ok(Event::Activity)
    }

    pub(super) fn cache_progress(&mut self, p: namecache::Progress<'id>) -> Result<Event, Failure> {
        if self.cache_connection == Connection::Unavailable {
            self.cache_connection = Connection::Polling;
        }
        match p {
            namecache::Progress::Completed(c) => {
                self.cache_input = None;
                self.cache_completed(c)
            }
            namecache::Progress::Lost { report, cause } => {
                self.cache_input = None;
                self.cache_connection = Connection::Polling;
                let recoverable = matches!(cause, namecache::LossCause::Requested)
                    || (self.limits.cache.reconnect
                        && match &cause {
                            namecache::LossCause::Eof
                            | namecache::LossCause::RetirementDeadline => true,
                            namecache::LossCause::Io(error) => {
                                gnunet_client_host::is_stream_loss(error)
                            }
                            _ => false,
                        });
                self.failure(
                    format!("zonemaster original NAMECACHE source loss: {cause:?}; {report:?}")
                        .into(),
                );
                let mut reconcile = false;
                for row in &mut self.jobs {
                    if row.cache.take().is_some() {
                        match self.core.cache_failed(row.job) {
                            Ok(()) => {
                                reconcile |= recoverable
                                    && !row.cancelled
                                    && !self.core.cancelled(row.job)?;
                            }
                            Err(Fault::Stale) => {}
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                if reconcile {
                    self.reconcile_publications()?;
                }
                Ok(Event::Activity)
            }
            namecache::Progress::Connected(_) => {
                self.cache_connection = Connection::Polling;
                Ok(Event::Activity)
            }
            namecache::Progress::ConnectRetry { error, .. } => {
                self.cache_connection = if crate::is_dependency_connect_retry(&error) {
                    Connection::TransportRetry
                } else {
                    Connection::Polling
                };
                Ok(Event::Activity)
            }
            namecache::Progress::Unavailable(e) => {
                self.cache_connection = Connection::Unavailable;
                self.failure(e.into());
                self.delay()?;
                Ok(Event::Backpressure)
            }
            namecache::Progress::Activity { read_bytes, .. } if read_bytes > 0 => {
                if self.cache_input.is_none() {
                    self.cache_input = Some(
                        Instant::now()
                            .checked_add(self.limits.control_timeout)
                            .ok_or(Fault::Overflow)?,
                    );
                }
                Ok(Event::Activity)
            }
            namecache::Progress::Ignored { .. } => {
                self.cache_input = None;
                Ok(Event::Activity)
            }
            namecache::Progress::Closed if !self.stopped => Err(Fault::Closed.into()),
            _ => Ok(Event::Activity),
        }
    }
}
