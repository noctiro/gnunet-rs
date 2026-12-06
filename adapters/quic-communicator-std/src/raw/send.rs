//! One ordered stream write, with the original MQ receipt after storage is released.
use super::{Failure, SendBody, SendId, Step};
use bytes::Bytes;
use gnunet_types::Error as Protocol;
use std::{
    future::Future,
    pin::{Pin, pin},
    slice,
    task::{Context, Poll},
};
use tokio::time::Instant;

pub(super) struct Sending {
    id: SendId,
    total: usize,
    phase: Phase,
}

enum Phase {
    Writing { body: Backing, hard: Instant },
    Accepted,
    Stopped { accepted: usize },
}

enum Backing {
    Copy { frame: SendBody, offset: usize },
    Share(Bytes),
}

enum Offer<'a> {
    Copy(&'a [u8]),
    Share(&'a mut Bytes),
}

impl Backing {
    fn new(frame: SendBody) -> Self {
        // On the ordered stream, Quinn can keep an entire allocation for a
        // partially written or acknowledged slice. Limit hidden backing to
        // at most one body length; copy on write for prefix-heavy frames.
        if frame.retained_bytes() <= frame.len().saturating_mul(2) {
            Self::Share(frame.into_bytes())
        } else {
            Self::Copy { frame, offset: 0 }
        }
    }

    fn remaining(&self) -> usize {
        match self {
            Self::Copy { frame, offset } => frame.len() - offset,
            Self::Share(bytes) => bytes.len(),
        }
    }

    fn poll_write(
        &mut self,
        write: impl FnOnce(Offer<'_>) -> Poll<Result<usize, quinn::WriteError>>,
    ) -> Poll<Result<usize, Failure>> {
        let before = self.remaining();
        let result = match self {
            Self::Copy { frame, offset } => write(Offer::Copy(&frame.as_ref()[*offset..])),
            Self::Share(bytes) => write(Offer::Share(bytes)),
        };
        let n = match result {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(Failure::Write(error))),
            Poll::Ready(Ok(n)) => n,
        };
        if n == 0 {
            return Poll::Ready(Err(Protocol::Io.into()));
        }
        if n > before {
            return Poll::Ready(Err(Protocol::Conflict.into()));
        }
        match self {
            Self::Copy { offset, .. } => *offset += n,
            Self::Share(bytes) if bytes.len() != before - n => {
                return Poll::Ready(Err(Protocol::Conflict.into()));
            }
            Self::Share(_) => {}
        }
        Poll::Ready(Ok(n))
    }
}

impl Sending {
    pub(super) fn new(id: SendId, body: SendBody, hard: Instant) -> Self {
        Self {
            id,
            total: body.len(),
            phase: Phase::Writing {
                body: Backing::new(body),
                hard,
            },
        }
    }

    pub(super) fn receipt(&self) -> (SendId, usize, usize) {
        let accepted = match &self.phase {
            Phase::Writing { body, .. } => self.total - body.remaining(),
            Phase::Accepted => self.total,
            Phase::Stopped { accepted } => *accepted,
        };
        (self.id, accepted, self.total)
    }

    pub(super) fn confirm_accepted(&self, id: SendId) -> Result<(), Failure> {
        if self.id != id {
            return Err(Protocol::Stale.into());
        }
        if !matches!(self.phase, Phase::Accepted) {
            return Err(Protocol::NotReady.into());
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        stream: &mut quinn::SendStream,
        cx: &mut Context<'_>,
    ) -> Result<Option<Step>, Failure> {
        self.poll_write(|offer| match offer {
            Offer::Copy(suffix) => Pin::new(stream).poll_write(cx, suffix),
            // Pending accepts nothing. On progress Quinn consumes exactly
            // the accepted prefix and the Bytes keeps the unsubmitted suffix.
            Offer::Share(suffix) => pin!(stream.write_chunks(slice::from_mut(suffix)))
                .poll(cx)
                .map_ok(|written| written.bytes),
        })
    }

    fn poll_write(
        &mut self,
        write: impl FnOnce(Offer<'_>) -> Poll<Result<usize, quinn::WriteError>>,
    ) -> Result<Option<Step>, Failure> {
        let Phase::Writing { body, hard } = &mut self.phase else {
            return Ok(None);
        };
        if Instant::now() >= *hard {
            return Err(Protocol::Deadline.into());
        }
        let Poll::Ready(written) = body.poll_write(write) else {
            return Ok(None);
        };
        let bytes = written?;
        let complete = body.remaining() == 0;
        if complete {
            self.phase = Phase::Accepted;
        }
        Ok(Some(Step::ProviderAccepted {
            id: self.id,
            bytes,
            complete,
        }))
    }

    pub(super) fn stop(&mut self) {
        if let Phase::Writing { body, .. } = &self.phase {
            self.phase = Phase::Stopped {
                accepted: self.total - body.remaining(),
            };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const WIRE: [u8; 6] = [0, 6, 0, 1, 2, 3];

    #[test]
    fn shared_send_keeps_original_backing_and_reports_each_prefix() -> Result<(), Failure> {
        let id = SendId(1);
        let body = SendBody::with_headroom(&WIRE, WIRE.len())?;
        let original = body.as_ref().as_ptr();
        let mut send = Sending::new(id, body, Instant::now() + Duration::from_secs(10));

        assert!(send.poll_write(|_| Poll::Pending)?.is_none());
        assert_eq!(send.receipt(), (id, 0, WIRE.len()));
        let mut provider = Bytes::new();
        let partial = send.poll_write(|offer| {
            let Offer::Share(suffix) = offer else {
                return Poll::Ready(Ok(0));
            };
            assert_eq!(suffix.as_ptr(), original);
            provider = suffix.split_to(2);
            Poll::Ready(Ok(provider.len()))
        })?;
        assert!(matches!(
            partial,
            Some(Step::ProviderAccepted { id: actual, bytes: 2, complete: false }) if actual == id
        ));
        assert_eq!(send.receipt(), (id, 2, WIRE.len()));
        let complete = send.poll_write(|offer| {
            let Offer::Share(suffix) = offer else {
                return Poll::Ready(Ok(0));
            };
            assert_eq!(*suffix, &WIRE[2..]);
            let n = suffix.len();
            let _accepted = suffix.split_to(n);
            Poll::Ready(Ok(n))
        })?;
        assert!(matches!(
            complete,
            Some(Step::ProviderAccepted { id: actual, bytes: 4, complete: true }) if actual == id
        ));
        send.stop();
        send.confirm_accepted(id)?;
        assert_eq!(send.receipt(), (id, WIRE.len(), WIRE.len()));
        assert_eq!(provider, WIRE[..2]);
        assert!(send.poll_write(|_| Poll::Ready(Ok(0)))?.is_none());
        Ok(())
    }

    #[test]
    fn stop_keeps_partial_receipt_with_shared_or_copied_backing() -> Result<(), Failure> {
        let id = SendId(2);
        for share in [false, true] {
            let mut send = Sending::new(
                id,
                SendBody::with_headroom(&WIRE, WIRE.len() + usize::from(!share))?,
                Instant::now() + Duration::from_secs(10),
            );
            let mut provider = Bytes::new();
            for (start, n) in [(0, 2), (2, 1)] {
                let _partial = send.poll_write(|offer| {
                    match offer {
                        Offer::Copy(suffix) => {
                            assert!(!share);
                            assert_eq!(suffix, &WIRE[start..]);
                        }
                        Offer::Share(suffix) => {
                            assert!(share);
                            assert_eq!(*suffix, &WIRE[start..]);
                            provider = suffix.split_to(n);
                        }
                    }
                    Poll::Ready(Ok(n))
                })?;
            }
            send.stop();
            assert_eq!(send.receipt(), (id, 3, WIRE.len()));
            assert!(matches!(
                send.confirm_accepted(id),
                Err(Failure::Protocol(Protocol::NotReady))
            ));
            assert!(send.poll_write(|_| Poll::Ready(Ok(0)))?.is_none());
            if share {
                assert_eq!(provider, WIRE[2..3]);
            }
        }
        Ok(())
    }

    #[test]
    fn expired_send_does_not_call_provider() -> Result<(), Failure> {
        let id = SendId(3);
        let mut send = Sending::new(id, SendBody::copy_from(&WIRE)?, Instant::now());
        assert!(matches!(
            send.poll_write(|_| Poll::Ready(Ok(0))),
            Err(Failure::Protocol(Protocol::Deadline))
        ));
        assert_eq!(send.receipt(), (id, 0, WIRE.len()));
        Ok(())
    }
}
