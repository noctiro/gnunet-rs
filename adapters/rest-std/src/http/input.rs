use super::Limits;
use crate::{Error, output::bytes};
use gnunet_service_runtime::connection::Connection;
use gnunet_types::Error as Fault;
use std::{future::poll_fn, pin::Pin, task::Poll};
use tokio::io::{AsyncRead, ReadBuf};
use zeroize::Zeroizing;

/// Retains the original encoded prefix until framing and routing finish.
pub(super) struct RequestInput {
    storage: Zeroizing<Vec<u8>>,
    used: usize,
    wire_bytes: usize,
    io_bytes: usize,
}

impl RequestInput {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            storage: Zeroizing::new(Vec::new()),
            used: 0,
            wire_bytes: limits.framing.wire_bytes,
            io_bytes: limits.io_bytes,
        }
    }

    pub(super) fn received(&self) -> &[u8] {
        &self.storage[..self.used]
    }

    pub(super) async fn read_more(&mut self, connection: &mut Connection) -> Result<(), Error> {
        let end = self.used.saturating_add(self.io_bytes).min(self.wire_bytes);
        if end == self.used {
            return Err(Fault::TooLarge.into());
        }
        if end > self.storage.len() {
            let size = end
                .max(self.storage.len().saturating_mul(2))
                .min(self.wire_bytes);
            // Growing a Vec can free its old allocation without erasing it.
            // Drop the original zeroizing owner after copying the actual prefix.
            let mut next = bytes(size)?;
            next[..self.used].copy_from_slice(self.received());
            self.storage = next;
        }
        let read = poll_fn(|cx| {
            let mut buffer = ReadBuf::new(&mut self.storage[self.used..end]);
            match Pin::new(&mut *connection).poll_read(cx, &mut buffer) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(buffer.filled().len())),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await?;
        if read == 0 {
            return Err(Fault::Closed.into());
        }
        self.used += read;
        Ok(())
    }
}
