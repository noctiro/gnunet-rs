use super::{ClientId, CloseCause};
use gnunet_service_runtime::{
    framing::{Framed, ReadStep},
    service::PeerAddress,
};
use std::task::{Context, Poll, Waker};

pub(super) struct Client {
    pub(super) id: ClientId,
    pub(super) peer: PeerAddress,
    pub(super) framed: Framed<()>,
    wake: Waker,
    next: Direction,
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
        framed: Framed<()>,
        wake: Waker,
    ) -> Self {
        Self {
            id,
            peer,
            framed,
            wake,
            next: Direction::Write,
        }
    }

    pub(super) fn poll(&mut self) -> Poll<Step> {
        let cx = &mut Context::from_waker(&self.wake);
        // One slot wake covers both halves. Alternate first choice on progress
        // so a stream with continuous input cannot starve its queued output.
        for direction in [self.next, self.next.other()] {
            let step = match direction {
                Direction::Read if self.framed.frame().is_some() => Poll::Ready(Step::Request),
                Direction::Read => self.framed.poll_read(cx).map(|result| match result {
                    Ok(ReadStep::Progress { bytes, .. }) => Step::Read { bytes },
                    Ok(ReadStep::Eof) => Step::Close(CloseCause::Eof),
                    Err(error) => Step::Close(CloseCause::Io(error)),
                }),
                Direction::Write => self.framed.poll_write(cx).map(|result| match result {
                    Ok(progress) => Step::Written {
                        bytes: progress.bytes,
                        complete: progress.complete,
                    },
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
}
