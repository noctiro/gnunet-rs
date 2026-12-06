use super::{ClientId, CloseCause};
use gnunet_pils::{Action, SharedService};
use gnunet_service_runtime::{
    framing::{Budget, Class, Framed, ReadStep, SendQueue},
    service::PeerAddress,
};
use gnunet_types::Error;
use gnunet_wire::official::{
    SharedFrame,
    pils::{DecodedRequest, SIGN_RESULT_LEN},
};
use std::task::{Context, Poll, Waker};

pub(super) struct Client {
    pub(super) id: ClientId,
    pub(super) peer: PeerAddress,
    pub(super) framed: Framed<Output>,
    wake: Waker,
    next: Direction,
    renewal: Renewal,
}

#[derive(Clone, Copy)]
pub(super) enum Output {
    Ordinary,
    Renewal,
}

// Combined credit includes exactly the retained renewal, when one is queued.
// Every ordinary admission still has the same effective frame and byte budget.
pub(super) const OUTPUT_CLASS: Class = Class::Reserved;

pub(super) const fn renewal_credit(bytes: usize) -> Budget {
    Budget { frames: 1, bytes }
}

#[derive(Clone, Copy)]
enum Renewal {
    Current,
    Pending,
    Queued { pending: bool },
}

#[derive(Clone, Copy)]
enum Direction {
    Read,
    Write,
}

impl Direction {
    const fn other(self) -> Self {
        match self {
            Self::Read => Self::Write,
            Self::Write => Self::Read,
        }
    }
}

pub(super) enum Step {
    Request,
    Read { bytes: usize },
    Written { bytes: usize, complete: bool },
    Close(CloseCause),
}

impl Client {
    pub(super) const fn new(
        id: ClientId,
        peer: PeerAddress,
        framed: Framed<Output>,
        wake: Waker,
    ) -> Self {
        Self {
            id,
            peer,
            framed,
            wake,
            next: Direction::Write,
            renewal: Renewal::Current,
        }
    }

    pub(super) fn defer_renewal(&mut self) {
        self.renewal = match self.renewal {
            Renewal::Queued { .. } => Renewal::Queued { pending: true },
            _ => Renewal::Pending,
        };
    }

    pub(super) fn enqueue_announcement(&mut self, frame: &SharedFrame) -> Result<(), Error> {
        self.framed
            .enqueue_frame(frame.clone().into(), Output::Ordinary, OUTPUT_CLASS)
            .map_err(|rejected| rejected.reason)?;
        // An explicit FEED replaces any renewal that has not entered the FIFO.
        self.renewal = match self.renewal {
            Renewal::Queued { .. } => Renewal::Queued { pending: false },
            _ => Renewal::Current,
        };
        Ok(())
    }

    pub(super) fn poll(&mut self, announcement: &SharedFrame) -> Poll<Step> {
        if matches!(self.renewal, Renewal::Pending) {
            let queued = self
                .framed
                .set_reserved(renewal_credit(announcement.bytes().len()))
                .and_then(|()| {
                    self.framed
                        .enqueue_frame(announcement.clone().into(), Output::Renewal, OUTPUT_CLASS)
                        .map_err(|rejected| rejected.reason)
                });
            if let Err(error) = queued {
                return Poll::Ready(Self::output_failure(error));
            }
            self.renewal = Renewal::Queued { pending: false };
        }
        let cx = &mut Context::from_waker(&self.wake);
        // One slot wake covers both halves. Alternate first choice on progress
        // so a stream with continuous input cannot starve its queued output.
        for direction in [self.next, self.next.other()] {
            let step = match direction {
                Direction::Read if self.framed.frame().is_some() => {
                    // Let an older reply drain during a renewal burst. A
                    // complete request already waits in bounded RX storage.
                    if matches!(self.renewal, Renewal::Queued { .. })
                        && !self.framed.capacity(SIGN_RESULT_LEN, OUTPUT_CLASS)
                    {
                        continue;
                    }
                    Poll::Ready(Step::Request)
                }
                Direction::Read => self.framed.poll_read(cx).map(|result| match result {
                    Ok(ReadStep::Progress { bytes, .. }) => Step::Read { bytes },
                    Ok(ReadStep::Eof) => Step::Close(CloseCause::Eof),
                    Err(error) => Step::Close(CloseCause::Io(error)),
                }),
                Direction::Write => self.framed.poll_write(cx).map(|result| match result {
                    Ok(progress) => {
                        if progress.complete && matches!(progress.origin, Output::Renewal) {
                            if let Err(error) = self.framed.set_reserved(Budget::default()) {
                                return Self::output_failure(error);
                            }
                            self.renewal = match self.renewal {
                                Renewal::Queued { pending: true } => Renewal::Pending,
                                _ => Renewal::Current,
                            };
                        }
                        Step::Written {
                            bytes: progress.bytes,
                            complete: progress.complete,
                        }
                    }
                    Err(error) => Step::Close(CloseCause::Io(error)),
                }),
            };
            if step.is_ready() {
                self.next = direction.other();
                return step;
            }
        }
        Poll::Pending
    }

    const fn output_failure(error: Error) -> Step {
        Step::Close(CloseCause::Output {
            error,
            crypto_error: None,
        })
    }
}

pub(super) fn process_request<const H: usize>(
    service: &mut SharedService<H>,
    request: DecodedRequest<'_>,
    scratch: &mut [u8],
    now: u64,
    mut queue: SendQueue<'_, Output>,
) -> Result<Action, CloseCause> {
    let Some(len) = request.reply_len() else {
        return service
            .receive_request(request, scratch, now, &mut [])
            .map_err(CloseCause::Protocol);
    };
    // Reserve the original MQ and its final zeroizing buffer before invoking
    // the key owner. Until publication, a failed encode drops the draft.
    let mut crypto_error = None;
    let mut protocol_error = None;
    queue
        .enqueue_encoded(len, Output::Ordinary, OUTPUT_CLASS, |out| {
            service
                .receive_request(request, scratch, now, out)
                .and_then(|action| match action {
                    Action::Reply {
                        len,
                        crypto_error: failure,
                    } => {
                        crypto_error = failure;
                        Ok(len)
                    }
                    _ => Err(Error::Conflict),
                })
                .inspect_err(|error| protocol_error = Some(*error))
        })
        .map_err(|error| {
            protocol_error.map_or(
                CloseCause::Output {
                    error,
                    crypto_error,
                },
                CloseCause::Protocol,
            )
        })?;
    Ok(Action::Reply { len, crypto_error })
}
