//! Share identical application output while each connection owns its FIFO.

use super::super::{App, Origin};
use gnunet_service_runtime::framing::{Class, FrameParts, Framed, SharedFrame};
use gnunet_types::Error;
use std::hash::{BuildHasher, RandomState};

/// Look up at most one candidate by its encoded RECEIVE header. The table
/// holds no bytes and is bounded by the configured client count.
pub(in crate::server) struct ApplicationFrameHints {
    hash: RandomState,
    slots: Vec<Option<FrameHint>>,
}

impl ApplicationFrameHints {
    pub(in crate::server) fn new(clients: usize) -> Self {
        let mut slots = Vec::new();
        if clients > 1 && slots.try_reserve_exact(clients).is_ok() {
            slots.resize(clients, None);
        }
        Self {
            hash: RandomState::new(),
            slots,
        }
    }

    pub(in crate::server) fn enqueue(
        &mut self,
        apps: &mut [Option<App<'_>>],
        row: usize,
        origin: Origin,
        frame: FrameParts<'_>,
    ) -> Result<(), Error> {
        let [prefix, _] = frame.slices();
        let slot = if self.slots.is_empty() {
            None
        } else {
            let index = (self.hash.hash_one(prefix) % self.slots.len() as u64) as usize;
            self.slots.get_mut(index)
        };
        let hint = slot.as_ref().and_then(|slot| **slot);
        let shared = if let Some(hint) = hint.filter(|hint| hint.row != row) {
            // Preflight the recipient before changing the source queue's storage.
            app_io(apps, row)?.reserve(frame.encoded_len(), Class::Ordinary)?;
            app_io(apps, hint.row)
                .ok()
                .and_then(|io| hint.share(io, frame))
        } else {
            None
        };
        let mut queue = app_io(apps, row)?.send_queue();
        match shared {
            Some(shared) => queue
                .enqueue_frame(shared.into(), origin, Class::Ordinary)
                .map_err(|rejected| rejected.reason)?,
            None => queue.enqueue_copy_parts(frame, origin, Class::Ordinary)?,
        }
        if let Some(slot) = slot {
            *slot = Some(FrameHint { row, origin });
        }
        Ok(())
    }
}

fn app_io<'a>(
    apps: &'a mut [Option<App<'_>>],
    row: usize,
) -> Result<&'a mut Framed<Origin>, Error> {
    apps.get_mut(row)
        .and_then(Option::as_mut)
        .map(|app| &mut app.io)
        .ok_or(Error::Stale)
}

#[derive(Clone, Copy)]
struct FrameHint {
    row: usize,
    origin: Origin,
}

impl FrameHint {
    fn share(self, io: &mut Framed<Origin>, frame: FrameParts<'_>) -> Option<SharedFrame> {
        // A closed or reused slot and a changed FIFO head invalidate a hint.
        // Even a live hint must match every byte; collisions only miss reuse.
        if io.front_origin()? != self.origin {
            return None;
        }
        let [prefix, body] = frame.slices();
        io.try_share_front(prefix, body).ok().flatten()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::server::Limits;
    use gnunet_service_runtime::{connection::Connection, framing::OwnedFrame};
    use std::net::Ipv4Addr;
    use tokio::net::{TcpListener, TcpStream};

    #[tokio::test]
    async fn candidate_reuses_only_the_live_original() -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let _peer = TcpStream::connect(listener.local_addr()?).await?;
        let (stream, _) = listener.accept().await?;
        let mut io = Limits::default()
            .app_framing(crate::core::Limits::default().frame_bytes)
            .connect(Connection::from_tcp(stream))?;
        let prefix = [0, 6, 0, 99];
        let frame = FrameParts::new(&prefix, &[1, 2])?;
        let bytes = OwnedFrame::copy_from_parts(&prefix, &[1, 2])?;
        let allocation = bytes.bytes().as_ptr();
        let origin = Origin {
            client: 1,
            sequence: 3,
        };
        let hint = FrameHint { row: 0, origin };
        io.enqueue_owned(bytes, origin, Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        assert!(
            hint.share(&mut io, FrameParts::new(&prefix, &[2, 1])?)
                .is_none()
        );
        let shared = hint.share(&mut io, frame).ok_or("missing shared frame")?;
        assert_eq!(shared.bytes().as_ptr(), allocation);

        assert_eq!(io.remove_unwritten(|_, _| true, |_, _| {}), 1);
        let replacement = Origin {
            client: 2,
            ..origin
        };
        io.enqueue_frame(shared.into(), replacement, Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        assert!(hint.share(&mut io, frame).is_none());
        Ok(())
    }
}
