//! Domain budgets over the shared original physical framing owner.
use gnunet_client::transport::{self as tr, FIXED_LEN};
#[cfg(test)]
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_service_runtime::{
    connection::Connection,
    framing::{
        Accounting, Budget, BufferedReadStep, Class, FixedFrameSpare, FrameStorage, Framed, Limits,
        ReadStep, ReceiveAhead, ReceiveStorage, SendQueue,
    },
};
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, MAX_MESSAGE_SIZE};
use std::{
    io,
    task::{Context, Poll},
};

// One TRANSPORT connection per host can batch a burst of small frames. Other
// links, including every application connection, have no staging allocation.
const TRANSPORT_READ_AHEAD_BYTES: usize = 1024;

fn framing_limits(limit: usize, frames: usize, slice: usize) -> Result<Limits, Error> {
    if limit < MAX_MESSAGE_SIZE || frames == 0 || slice == 0 {
        return Err(Error::Capacity);
    }
    Ok(Limits {
        frame_bytes: MAX_MESSAGE_SIZE,
        ordinary: Budget {
            frames,
            bytes: limit,
        },
        reserved: Budget::default(),
        accounting: Accounting::Retained,
        io_slice_bytes: slice,
    })
}

pub(crate) struct Link {
    io: Framed<()>,
}
impl Link {
    pub(crate) fn new(
        connection: Connection,
        limit: usize,
        frames: usize,
        slice: usize,
    ) -> Result<Self, Error> {
        Self::new_with_storage(connection, limit, frames, slice, ReceiveStorage::Reuse)
    }
    pub(crate) fn new_application(
        connection: Connection,
        limits: crate::Limits,
    ) -> Result<Self, Error> {
        Self::new_with_storage(
            connection,
            limits.max_pending_bytes,
            limits.max_pending_frames,
            limits.io_slice_bytes,
            ReceiveStorage::TransferLarge,
        )
    }
    fn new_with_storage(
        connection: Connection,
        limit: usize,
        frames: usize,
        slice: usize,
        storage: ReceiveStorage,
    ) -> Result<Self, Error> {
        Ok(Self {
            io: Framed::with_receive_storage(
                connection,
                framing_limits(limit, frames, slice)?,
                storage,
            )?,
        })
    }
    pub(crate) fn capacity(&self, bytes: usize) -> bool {
        self.io.capacity(bytes, Class::Ordinary)
    }
    #[cfg(test)]
    pub(crate) fn enqueue(&mut self, bytes: Vec<u8>) -> Result<(), Error> {
        self.io
            .enqueue_owned(OwnedFrame::new(bytes), (), Class::Ordinary)
            .map_err(|rejected| rejected.reason)
    }
    #[cfg(test)]
    pub(crate) fn send_queue(&mut self) -> SendQueue<'_, ()> {
        self.io.send_queue()
    }
    pub(crate) fn enqueue_frame(&mut self, frame: FrameStorage) -> Result<(), Error> {
        self.io
            .enqueue_frame(frame, (), Class::Ordinary)
            .map_err(|rejected| rejected.reason)
    }
    pub(crate) fn frame(&self) -> Option<&[u8]> {
        self.io.frame()
    }
    pub(crate) fn with_frame_input<R>(
        &mut self,
        use_frame: impl FnOnce(FrameInput<'_>) -> R,
    ) -> Option<R> {
        self.io.with_frame_input(use_frame)
    }
    pub(crate) fn release(&mut self) {
        self.io.release_frame();
    }
    pub(crate) fn retire(&mut self) {
        self.io.retire();
    }
    pub(crate) fn poll_rx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.io.poll_read(cx).map(|result| {
            result.and_then(|step| match step {
                ReadStep::Progress { complete, .. } => Ok(complete),
                ReadStep::Eof => Err(io::ErrorKind::UnexpectedEof.into()),
            })
        })
    }
    pub(crate) fn poll_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io
            .poll_write_untracked_batch(cx)
            .map(|result| result.map(|_| ()))
    }
}

/// One original TRANSPORT stream and its bounded receive-credit storage.
pub(crate) struct TransportLink {
    io: Framed<(), ReceiveAhead<TRANSPORT_READ_AHEAD_BYTES>>,
    credits: FixedFrameSpare,
}

pub(crate) struct TransportOutput<'a> {
    pub(crate) queue: SendQueue<'a, ()>,
    pub(crate) credits: &'a mut FixedFrameSpare,
}

impl TransportLink {
    pub(crate) fn new(
        connection: Connection,
        limits: crate::Limits,
        identity: tr::PeerId,
    ) -> Result<Self, Error> {
        let mut framing = framing_limits(
            limits.max_pending_bytes,
            limits.max_pending_frames,
            limits.io_slice_bytes,
        )?;
        let frames = limits
            .max_peers
            .checked_mul(tr::RECEIVE_WINDOW)
            .and_then(|n| n.checked_add(2))
            .ok_or(Error::Capacity)?;
        framing.reserved = Budget {
            frames,
            bytes: frames.checked_mul(FIXED_LEN).ok_or(Error::Capacity)?,
        };
        let mut io = Framed::with_read_ahead(connection, framing, ReceiveStorage::Reuse)?;
        let mut credits = FixedFrameSpare::new(FIXED_LEN)?;
        let mut start = credits.prepare()?;
        tr::Request::Start(tr::Start::new(Some(identity), true)).encode(start.bytes_mut())?;
        io.enqueue_owned(start.freeze(), (), Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        Ok(Self { io, credits })
    }

    pub(crate) fn capacity(&self, bytes: usize) -> bool {
        self.io.capacity(bytes, Class::Ordinary)
    }

    pub(crate) fn send_queue(&mut self) -> SendQueue<'_, ()> {
        self.io.send_queue()
    }

    pub(crate) fn consume_frame<R>(
        &mut self,
        consume: impl FnOnce(&mut [u8], TransportOutput<'_>) -> R,
    ) -> Option<R> {
        let credits = &mut self.credits;
        self.io.consume_frame_with_send_queue(|frame, queue| {
            consume(frame, TransportOutput { queue, credits })
        })
    }

    #[cfg(test)]
    pub(crate) fn output(&mut self) -> TransportOutput<'_> {
        TransportOutput {
            queue: self.io.send_queue(),
            credits: &mut self.credits,
        }
    }

    pub(crate) fn poll_rx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<bool>> {
        self.io.poll_read_ahead(cx).map(|result| {
            result.and_then(|step| match step {
                BufferedReadStep::Progress { complete, .. } => Ok(complete),
                BufferedReadStep::Eof => Err(io::ErrorKind::UnexpectedEof.into()),
            })
        })
    }

    pub(crate) fn poll_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.io
            .poll_write_untracked_batch_reusing(cx, &mut self.credits)
            .map(|result| result.map(|_| ()))
    }
}
