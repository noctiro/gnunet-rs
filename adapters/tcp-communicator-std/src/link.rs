//! TCP communicator IPC budgets and physical connection replacement.
use crate::ServiceCause;
use gnunet_service_runtime::{
    connection::Connection,
    framing::{
        Accounting, Budget, Class, FrameParts, Framed, Limits, MAX_MESSAGE_SIZE, OwnedFrame,
        ReadStep, ReceiveStorage, SendQueue, StagedFrames,
    },
};
use gnunet_types::{Error, Rejected};
use std::{
    io,
    task::{Context, Poll},
};

const IO_QUANTUM: usize = 32 * 1024;
const CLEANUP: Budget = Budget {
    frames: 4,
    bytes: 128,
};

enum State {
    Online(Framed<Option<u32>>),
    Offline(StagedFrames<Option<u32>>),
}

pub(crate) struct Link {
    state: State,
    ordinary: Budget,
    receive: ReceiveStorage,
}

impl Link {
    pub(crate) fn new(
        connection: Connection,
        max_bytes: usize,
        max_frames: usize,
    ) -> Result<Self, Error> {
        Self::with_receive_storage(connection, max_bytes, max_frames, ReceiveStorage::Reuse)
    }

    pub(crate) fn new_transport(
        connection: Connection,
        max_bytes: usize,
        max_frames: usize,
    ) -> Result<Self, Error> {
        Self::with_receive_storage(
            connection,
            max_bytes,
            max_frames,
            ReceiveStorage::TransferLarge,
        )
    }

    fn with_receive_storage(
        connection: Connection,
        max_bytes: usize,
        max_frames: usize,
        receive: ReceiveStorage,
    ) -> Result<Self, Error> {
        if max_frames == 0
            || max_bytes < MAX_MESSAGE_SIZE
            || max_bytes.checked_add(CLEANUP.bytes).is_none()
        {
            return Err(Error::Capacity);
        }
        max_frames
            .checked_add(CLEANUP.frames)
            .ok_or(Error::Overflow)?;
        let ordinary = Budget {
            frames: max_frames,
            bytes: max_bytes,
        };
        let io = Framed::with_receive_storage(
            connection,
            Limits {
                frame_bytes: MAX_MESSAGE_SIZE,
                ordinary,
                reserved: CLEANUP,
                accounting: Accounting::Retained,
                io_slice_bytes: IO_QUANTUM,
            },
            receive,
        )?;
        Ok(Self {
            state: State::Online(io),
            ordinary,
            receive,
        })
    }

    pub(crate) fn empty(&self) -> bool {
        let queued = match &self.state {
            State::Online(io) => io.queued_frames(),
            State::Offline(staged) => staged.queued_frames(),
        };
        queued == 0
    }

    pub(crate) fn input_idle(&self) -> bool {
        match &self.state {
            State::Online(io) => io.read_progress_bytes() == 0,
            State::Offline(_) => true,
        }
    }

    pub(crate) fn matches_capacity(&self, bytes: usize, frames: usize) -> bool {
        self.ordinary.bytes == bytes && self.ordinary.frames == frames
    }

    pub(crate) fn online(&self) -> bool {
        matches!(self.state, State::Online(_))
    }

    pub(crate) fn disconnect(&mut self) {
        if let State::Online(io) = &mut self.state {
            self.state = State::Offline(io.retire_for_replacement());
        }
    }

    pub(crate) fn attach(&mut self, connection: Connection) -> Result<(), Rejected<Connection>> {
        let State::Offline(staged) = &mut self.state else {
            return Err(Rejected {
                reason: Error::Conflict,
                value: connection,
            });
        };
        self.state = State::Online(staged.bind_with_receive_storage(connection, self.receive));
        Ok(())
    }

    fn send_queue(&mut self) -> SendQueue<'_, Option<u32>> {
        match &mut self.state {
            State::Online(io) => io.send_queue(),
            State::Offline(staged) => staged.send_queue(),
        }
    }

    pub(crate) fn cleanup(&mut self, bytes: &[u8]) -> Result<(), Error> {
        match &mut self.state {
            State::Online(io) => io.enqueue_copy(bytes, None, Class::Reserved),
            State::Offline(_) => Ok(()),
        }
    }

    pub(crate) fn enqueue(&mut self, bytes: &[u8]) -> Result<(), Error> {
        self.send_queue().enqueue_copy(bytes, None, Class::Ordinary)
    }

    pub(crate) fn enqueue_parts(&mut self, parts: FrameParts<'_>) -> Result<(), Error> {
        self.send_queue()
            .enqueue_copy_parts(parts, None, Class::Ordinary)
    }

    pub(crate) fn enqueue_encoded(
        &mut self,
        len: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<(), Error> {
        self.send_queue()
            .enqueue_encoded(len, None, Class::Ordinary, encode)
    }

    pub(crate) fn tagged(&mut self, bytes: &[u8], tag: u32) -> Result<(), Error> {
        self.send_queue()
            .enqueue_copy(bytes, Some(tag), Class::Ordinary)
    }

    pub(crate) fn cancel_offline(&mut self, tag: u32) {
        if let State::Offline(staged) = &mut self.state {
            staged
                .send_queue()
                .remove_unwritten(|origin, _| origin == Some(tag), |_, _| {});
        }
    }

    pub(crate) fn frame(&self) -> Option<&[u8]> {
        match &self.state {
            State::Online(io) => io.frame(),
            State::Offline(_) => None,
        }
    }

    /// Retain the validated SEND suffix after its peer has reserved a queue slot.
    /// A suitably sized cache or large input moves with its original prefix.
    pub(crate) fn retain_body(&mut self, prefix: usize) -> Result<OwnedFrame, Error> {
        let State::Online(io) = &mut self.state else {
            return Err(Error::NotReady);
        };
        io.with_retainable_frame_input(MAX_MESSAGE_SIZE, |mut input| {
            input.skip_prefix(prefix)?;
            input.try_retain(MAX_MESSAGE_SIZE)
        })
        .ok_or(Error::NotReady)?
    }

    pub(crate) fn recycle_body(&mut self, message: OwnedFrame) {
        if let State::Online(io) = &mut self.state {
            io.recycle_payload(message);
        }
    }

    pub(crate) fn release(&mut self) {
        if let State::Online(io) = &mut self.state {
            io.release_frame();
        }
    }

    pub(crate) fn poll_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.state {
            State::Online(io) => io.poll_write(cx).map(|result| result.map(|_| ())),
            State::Offline(_) => Poll::Pending,
        }
    }

    pub(crate) fn poll_rx(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ServiceCause>> {
        let State::Online(io) = &mut self.state else {
            return Poll::Pending;
        };
        io.poll_read(cx).map(|result| match result {
            Ok(ReadStep::Progress { .. }) => Ok(()),
            Ok(ReadStep::Eof) => Err(ServiceCause::Io(io::ErrorKind::UnexpectedEof.into())),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                Err(ServiceCause::Protocol(Error::Malformed))
            }
            Err(error) => Err(ServiceCause::Io(error)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::poll_fn;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test(flavor = "current_thread")]
    async fn only_new_uncanceled_frames_reach_the_replacement_stream() -> TestResult {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (client, mut old) = crate::test_support::pair().await?;
            let mut link = Link::new(Connection::from_tcp(client), MAX_MESSAGE_SIZE * 2, 3)?;
            old.write_all(&[0, 8]).await?;
            poll_fn(|cx| link.poll_rx(cx)).await?;
            if link.input_idle() || link.frame().is_some() {
                return Err("old input must retain only a partial header".into());
            }

            let mut old_frame = vec![0; MAX_MESSAGE_SIZE];
            old_frame[..2].copy_from_slice(&u16::MAX.to_be_bytes());
            link.enqueue(&old_frame)?;
            poll_fn(|cx| link.poll_tx(cx)).await?;
            if link.empty() {
                return Err("the old frame must still have an unwritten suffix".into());
            }
            link.disconnect();
            if !link.input_idle() || !link.empty() {
                return Err("retirement must discard the old cursors and queue".into());
            }

            let first = [0, 4, 0, 1];
            let canceled = [0, 4, 0, 2];
            let last = [0, 4, 0, 3];
            link.enqueue(&first)?;
            link.tagged(&canceled, 7)?;
            link.enqueue(&last)?;
            link.cancel_offline(7);
            let (client, mut replacement) = crate::test_support::pair().await?;
            link.attach(Connection::from_tcp(client))
                .map_err(|error| error.reason)?;
            while !link.empty() {
                poll_fn(|cx| link.poll_tx(cx)).await?;
            }
            let mut received = [0; 8];
            replacement.read_exact(&mut received).await?;
            if received[..4] != first || received[4..] != last {
                return Err(
                    "the replacement received anything other than its own staged FIFO".into(),
                );
            }
            replacement.write_all(&first).await?;
            while link.frame().is_none() {
                poll_fn(|cx| link.poll_rx(cx)).await?;
            }
            if link.frame() != Some(first.as_slice()) {
                return Err("replacement input must start at its own frame boundary".into());
            }
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn send_moves_suitable_backing_and_reuses_it_after_staging() -> TestResult {
        use gnunet_tcp_communicator_core::services::Transport;

        let (client, service) = crate::test_support::pair().await?;
        let mut link = Link::new_transport(Connection::from_tcp(client), MAX_MESSAGE_SIZE, 1)?;
        let mut service = service;
        for generation in 0..2 {
            if generation != 0 {
                link.disconnect();
                let (client, replacement) = crate::test_support::pair().await?;
                link.attach(Connection::from_tcp(client))
                    .map_err(|error| error.reason)?;
                service = replacement;
            }
            tokio::time::timeout(Duration::from_secs(2), async {
                let mut previous = None;
                for length in [1072u16, 1072, 8192] {
                    let mut wire = vec![0x35; usize::from(length)];
                    wire[..2].copy_from_slice(&length.to_be_bytes());
                    wire[2..4].copy_from_slice(&1209u16.to_be_bytes());
                    wire[48..50].copy_from_slice(&(length - 48).to_be_bytes());
                    service.write_all(&wire).await?;
                    while link.frame().is_none() {
                        poll_fn(|cx| link.poll_rx(cx)).await?;
                    }
                    let ready = link.frame().ok_or(Error::NotReady)?;
                    let Transport::Send(_, _, _, message) = Transport::decode(ready)? else {
                        return Err(Error::Malformed.into());
                    };
                    let payload = message.as_ptr();
                    let prefix = ready.len() - message.len();
                    if !matches!(link.retain_body(wire.len()), Err(Error::Truncated))
                        || link.frame() != Some(wire.as_slice())
                    {
                        return Err(
                            "refused retention must preserve the complete original frame".into(),
                        );
                    }
                    let held = link.retain_body(prefix)?;
                    if held.bytes().as_ptr() != payload
                        || held.bytes() != &wire[prefix..]
                        || !link.input_idle()
                    {
                        return Err("SEND must transfer the original buffer on this MQ".into());
                    }
                    if length == 1072 {
                        assert!(previous.is_none_or(|original| original == payload));
                        previous = Some(payload);
                    }
                    link.recycle_body(held);
                }
                Ok::<_, Box<dyn std::error::Error>>(())
            })
            .await??;
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn malformed_input_retires_the_original_read_cursor() -> TestResult {
        use std::task::Waker;

        let (client, mut service) = crate::test_support::pair().await?;
        let mut link = Link::new(Connection::from_tcp(client), MAX_MESSAGE_SIZE, 1)?;
        service.write_all(&[0, 3, 0, 1, 0, 4, 0, 2]).await?;
        let error = tokio::time::timeout(Duration::from_secs(2), async {
            loop {
                if let Err(error) = poll_fn(|cx| link.poll_rx(cx)).await {
                    return error;
                }
            }
        })
        .await?;
        if !matches!(error, ServiceCause::Protocol(Error::Malformed)) {
            return Err(error.into());
        }
        if link
            .poll_rx(&mut Context::from_waker(Waker::noop()))
            .is_ready()
        {
            return Err("malformed input must fence the rest of the original stream".into());
        }
        Ok(())
    }
}
