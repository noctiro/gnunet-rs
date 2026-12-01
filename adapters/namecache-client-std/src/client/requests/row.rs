//! One original NAMECACHE request and its physical exposure.

use super::{
    body::{Body, Draft, Purpose},
    order::{Ready, Schedule},
};
use crate::{
    Cancellation, Completion, Epoch, Error, Kind, LocalReason, Operation, Outcome, Submission,
    client::Origin,
};
use gnunet_service_runtime::framing::{Framed, WriteProgress};
use gnunet_types::Error as Fault;
use std::{num::NonZeroUsize, time::Duration};
use tokio::time::Instant;

pub(in crate::client) struct Bounds {
    pub(in crate::client) expires: u64,
    pub(in crate::client) hard: Instant,
}

#[derive(Clone, Copy)]
struct Drain {
    reason: LocalReason,
    until: Instant,
}

enum Transfer {
    Unwritten,
    Partial {
        sent: NonZeroUsize,
        drain: Option<Drain>,
    },
}

enum Phase<'id> {
    Buffered,
    Sending {
        epoch: Epoch<'id>,
        transfer: Transfer,
    },
    AwaitReply(Epoch<'id>),
    Finished {
        epoch: Option<Epoch<'id>>,
        outcome: Outcome,
    },
}

pub(in crate::client) struct Request<'id> {
    operation: Operation<'id>,
    rid: u32,
    body: Body,
    len: usize,
    bounds: Bounds,
    phase: Phase<'id>,
}

impl<'id> Request<'id> {
    pub(super) fn new(
        operation: Operation<'id>,
        request: Draft<'_>,
        rid: u32,
        len: usize,
        bounds: Bounds,
    ) -> Result<Self, Fault> {
        Ok(Self {
            operation,
            rid,
            body: Body::new(request, rid, len)?,
            len,
            bounds,
            phase: Phase::Buffered,
        })
    }

    pub(in crate::client) const fn operation(&self) -> Operation<'id> {
        self.operation
    }

    pub(in crate::client) const fn rid(&self) -> u32 {
        self.rid
    }

    fn kind(&self) -> Kind {
        match self.purpose() {
            Purpose::Lookup(_) => Kind::Lookup,
            Purpose::Cache => Kind::Cache,
            Purpose::Delete => Kind::Delete,
        }
    }

    pub(in crate::client) const fn purpose(&self) -> Purpose<'_> {
        self.body.purpose()
    }

    pub(in crate::client) fn expects_reply(&self, origin: Epoch<'id>) -> bool {
        matches!(self.phase, Phase::AwaitReply(epoch) if epoch == origin)
    }

    pub(super) fn is_finished(&self) -> bool {
        matches!(self.phase, Phase::Finished { .. })
    }

    pub(super) fn exposed(&self) -> bool {
        matches!(
            self.submission(),
            Submission::Partial { .. } | Submission::Written { .. }
        )
    }

    pub(super) fn retained_bytes(&self) -> usize {
        match self.phase {
            Phase::Buffered | Phase::Sending { .. } => self.body.capacity(),
            Phase::AwaitReply(_) | Phase::Finished { .. } => 0,
        }
    }

    pub(super) fn schedule(&self) -> Schedule {
        match self.phase {
            Phase::Buffered => Schedule::Buffered(self.bounds.hard),
            Phase::Sending {
                transfer: Transfer::Partial { drain: Some(_), .. },
                ..
            } => Schedule::Draining,
            Phase::Sending { .. } | Phase::AwaitReply(_) => Schedule::InFlight(self.bounds.hard),
            Phase::Finished { .. } => Schedule::Finished,
        }
    }

    pub(super) fn ready(&self) -> Option<(Ready, u64)> {
        Some((self.schedule().ready()?, self.operation.serial))
    }

    pub(super) fn logical(&self) -> Option<u64> {
        self.schedule().active().then_some(self.bounds.expires)
    }

    pub(super) fn hard(&self) -> Option<Instant> {
        self.schedule().hard()
    }

    pub(super) fn drain(&self) -> Option<Instant> {
        match self.phase {
            Phase::Sending {
                transfer:
                    Transfer::Partial {
                        drain: Some(drain), ..
                    },
                ..
            } => Some(drain.until),
            _ => None,
        }
    }

    pub(in crate::client) fn queue(
        &mut self,
        framed: &mut Framed<Origin<'id>>,
        epoch: Epoch<'id>,
    ) -> Result<Option<Origin<'id>>, Error> {
        if !matches!(self.phase, Phase::Buffered) {
            return Err(Fault::Conflict.into());
        }
        let origin = Origin {
            epoch,
            operation: self.operation,
            rid: self.rid,
        };
        match self.body.enqueue(&mut framed.send_queue(), origin) {
            Ok(()) => {
                self.phase = Phase::Sending {
                    epoch,
                    transfer: Transfer::Unwritten,
                };
                Ok(Some(origin))
            }
            Err(Fault::WouldBlock) => Ok(None),
            Err(reason) => Err(reason.into()),
        }
    }

    pub(in crate::client) fn written(
        &mut self,
        progress: WriteProgress<Origin<'id>>,
    ) -> Result<(), Fault> {
        let Phase::Sending { epoch, transfer } = &mut self.phase else {
            return Err(Fault::StaleGeneration);
        };
        if progress.origin
            != (Origin {
                epoch: *epoch,
                operation: self.operation,
                rid: self.rid,
            })
        {
            return Err(Fault::StaleGeneration);
        }
        let (previous, drain) = match transfer {
            Transfer::Unwritten => (0, None),
            Transfer::Partial { sent, drain } => (sent.get(), *drain),
        };
        let sent = previous
            .checked_add(progress.bytes)
            .ok_or(Fault::Overflow)?;
        if progress.complete {
            if sent != self.len {
                return Err(Fault::Conflict);
            }
            self.phase = Phase::AwaitReply(*epoch);
            if let Some(drain) = drain {
                self.finish_local(drain.reason);
            }
        } else if sent < self.len {
            let sent = NonZeroUsize::new(sent).ok_or(Fault::Conflict)?;
            *transfer = Transfer::Partial { sent, drain };
        } else {
            return Err(Fault::Conflict);
        }
        Ok(())
    }

    pub(in crate::client) fn cancel(
        &mut self,
        framed: Option<&mut Framed<Origin<'id>>>,
        reason: LocalReason,
        grace: Duration,
    ) -> Result<Cancellation, Error> {
        match &mut self.phase {
            Phase::Finished { .. } => return Ok(Cancellation::Completed),
            Phase::Buffered => {}
            Phase::Sending {
                epoch,
                transfer: Transfer::Unwritten,
            } => {
                let origin = Origin {
                    epoch: *epoch,
                    operation: self.operation,
                    rid: self.rid,
                };
                let removed = framed
                    .ok_or(Fault::StaleGeneration)?
                    .send_queue()
                    .remove_unwritten_by_origin(|candidate| candidate == origin, |_, _| {});
                if removed != 1 {
                    return Err(Fault::Conflict.into());
                }
            }
            Phase::Sending {
                transfer: Transfer::Partial { drain, .. },
                ..
            } => {
                if drain.is_none() {
                    let until = Instant::now()
                        .min(self.bounds.hard)
                        .checked_add(grace)
                        .ok_or(Fault::Overflow)?;
                    *drain = Some(Drain { reason, until });
                }
                return Ok(Cancellation::Draining);
            }
            Phase::AwaitReply(_) => {
                // A full write cannot be revoked. Its original RID will never be reused.
                self.finish_local(reason);
                return Ok(Cancellation::Unknown);
            }
        }
        self.finish_local(reason);
        Ok(Cancellation::Unsent)
    }

    fn submission(&self) -> Submission {
        match self.phase {
            Phase::Sending {
                transfer: Transfer::Partial { sent, .. },
                ..
            } => Submission::Partial {
                bytes: sent.get(),
                total: self.len,
            },
            Phase::AwaitReply(_) => Submission::Written { bytes: self.len },
            Phase::Finished {
                outcome: Outcome::Local { submission, .. },
                ..
            } => submission,
            _ => Submission::Unsent,
        }
    }

    pub(in crate::client) fn finish(&mut self, outcome: Outcome) {
        let epoch = match self.phase {
            Phase::Buffered => None,
            Phase::Sending { epoch, .. } | Phase::AwaitReply(epoch) => Some(epoch),
            Phase::Finished { epoch, .. } => epoch,
        };
        self.body.discard_buffered();
        self.phase = Phase::Finished { epoch, outcome };
    }

    fn finish_local(&mut self, reason: LocalReason) {
        self.finish(Outcome::Local {
            reason,
            submission: self.submission(),
        });
    }

    pub(super) fn finish_loss(&mut self, reason: LocalReason) {
        let recorded = match self.phase {
            Phase::Sending {
                transfer:
                    Transfer::Partial {
                        drain: Some(drain), ..
                    },
                ..
            } => drain.reason,
            _ => reason,
        };
        self.finish_local(recorded);
    }

    pub(super) fn into_completion(self) -> Option<Completion<'id>> {
        let kind = self.kind();
        let Phase::Finished { epoch, outcome } = self.phase else {
            return None;
        };
        Some(Completion {
            operation: self.operation,
            epoch,
            request_id: self.rid,
            kind,
            outcome,
        })
    }

    #[cfg(test)]
    pub(in crate::client) fn set_hard(&mut self, target: Instant) {
        self.bounds.hard = target;
    }

    #[cfg(test)]
    pub(in crate::client) fn model_partial(&mut self, epoch: Epoch<'id>, target: Instant) {
        self.bounds.hard = target;
        self.phase = Phase::Sending {
            epoch,
            transfer: Transfer::Partial {
                sent: NonZeroUsize::MIN,
                drain: None,
            },
        };
    }
}
