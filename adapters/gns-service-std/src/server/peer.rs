//! Native deadlines and send admission on the original client stream.

use super::{Fault, Limits, Peer, PeerId, Reply, calls};
use gnunet_resources::try_reserve_bounded_deque;
use gnunet_service_runtime::{
    connection::Connection,
    framing::{
        Accounting, Budget, Class, Framed, Limits as FrameLimits, MAX_MESSAGE_SIZE, WriteProgress,
    },
};
use std::{
    collections::VecDeque,
    io,
    task::{Context, Poll},
};
use tokio::time::Instant;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Credit {
    Admission,
    PeerCall,
    Output,
}

#[derive(Default)]
pub(super) enum Input {
    #[default]
    Empty,
    Active(Instant),
    Blocked {
        hard: Instant,
        credit: Credit,
    },
}

impl Input {
    pub(super) fn hard(&self) -> Option<Instant> {
        match *self {
            Self::Empty => None,
            Self::Active(hard) | Self::Blocked { hard, .. } => Some(hard),
        }
    }

    pub(super) fn blocked(&self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    pub(super) fn block(&mut self, credit: Credit) -> Result<(), Fault> {
        *self = Self::Blocked {
            hard: self.hard().ok_or(Fault::NotReady)?,
            credit,
        };
        Ok(())
    }

    pub(super) fn release_credit(&mut self, released: Credit) {
        if let Self::Blocked { hard, credit } = *self
            && credit == released
        {
            *self = Self::Active(hard);
        }
    }
}

/// The possible minima of the send FIFO, in write order.
///
/// A later frame with an earlier deadline makes the preceding larger deadlines
/// irrelevant: those frames finish first, or the later frame expires with them.
/// Keep equal entries in order so completion needs only the original deadline.
pub(super) struct OutputDeadlines {
    first: Option<Instant>,
    rest: VecDeque<Instant>,
    rest_limit: usize,
}

impl OutputDeadlines {
    fn new(max_frames: usize) -> Self {
        Self {
            first: None,
            rest: VecDeque::new(),
            rest_limit: max_frames.saturating_sub(1),
        }
    }

    pub(super) fn first(&self) -> Option<Instant> {
        self.first
    }

    fn reserve(&mut self, hard: Instant) -> Result<(), Fault> {
        if self.first.is_some_and(|first| first <= hard)
            && self.rest.back().is_none_or(|&last| last <= hard)
        {
            try_reserve_bounded_deque(&mut self.rest, self.rest_limit, 1)?;
        }
        Ok(())
    }

    fn push_reserved(&mut self, hard: Instant) {
        if self.first.is_none_or(|first| hard < first) {
            self.first = Some(hard);
            self.rest.clear();
            return;
        }
        while self.rest.back().is_some_and(|&last| hard < last) {
            self.rest.pop_back();
        }
        self.rest.push_back(hard);
    }

    fn complete(&mut self, hard: Instant) {
        if self.first == Some(hard) {
            self.first = self.rest.pop_front();
        }
    }
}

impl<'p> Peer<'p> {
    pub(super) fn new(
        id: PeerId<'p>,
        connection: Connection,
        limits: Limits,
    ) -> Result<Self, Fault> {
        Ok(Self {
            io: Framed::new(
                connection,
                FrameLimits {
                    frame_bytes: MAX_MESSAGE_SIZE,
                    ordinary: limits.output,
                    reserved: Budget::default(),
                    accounting: Accounting::Retained,
                    io_slice_bytes: limits.io_chunk_bytes,
                },
            )?,
            input: Input::Empty,
            calls: calls::Owned::new(id),
            output: OutputDeadlines::new(limits.output.frames),
        })
    }

    pub(super) fn id(&self) -> PeerId<'p> {
        self.calls.peer()
    }

    pub(super) fn deadline(&self) -> Option<Instant> {
        match (self.input.hard(), self.output.first()) {
            (Some(input), Some(output)) => Some(input.min(output)),
            (input, output) => input.or(output),
        }
    }

    pub(super) fn end_input(&mut self) {
        self.io.release_frame();
        self.input = Input::Empty;
    }

    pub(super) fn try_queue(
        &mut self,
        origin: Reply,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Fault>,
    ) -> Result<bool, Fault> {
        if !self.io.capacity(len, Class::Ordinary) {
            return Ok(false);
        }
        self.output.reserve(origin.hard)?;
        self.io
            .send_queue()
            .enqueue_encoded(len, origin, Class::Ordinary, encode)?;
        self.output.push_reserved(origin.hard);
        Ok(true)
    }

    pub(super) fn poll_output(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<WriteProgress<Reply>>> {
        let progress = match self.io.poll_write(cx) {
            Poll::Ready(Ok(progress)) => progress,
            other => return other,
        };
        if progress.complete {
            self.output.complete(progress.origin.hard);
        }
        Poll::Ready(Ok(progress))
    }
}
