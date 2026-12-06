//! Reusable native read windows and the ciphertext retained by each peer.

use crate::HostError;
use gnunet_service_runtime::connection::Connection;
use gnunet_tcp_communicator_core::wire::MAX_RECORD;
use gnunet_types::Error;
use std::{
    mem,
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::{AsyncRead, ReadBuf};

// Retain a short preamble or unread tail in the space already needed by a Vec.
const INLINE_INPUT_BYTES: usize = mem::size_of::<Vec<u8>>();

enum Storage {
    Inline([u8; INLINE_INPUT_BYTES]),
    Compact(Vec<u8>),
    Window { bytes: Vec<u8>, compactable: bool },
}

pub(crate) struct Pending {
    storage: Storage,
    unread: Range<usize>,
}

impl Pending {
    pub(crate) fn retain(bytes: &[u8]) -> Result<Option<Self>, Error> {
        if bytes.is_empty() {
            return Ok(None);
        }
        if bytes.len() > MAX_RECORD {
            return Err(Error::Capacity);
        }
        let storage = if bytes.len() <= INLINE_INPUT_BYTES {
            let mut inline = [0; INLINE_INPUT_BYTES];
            inline[..bytes.len()].copy_from_slice(bytes);
            Storage::Inline(inline)
        } else {
            let mut compact = Vec::new();
            compact
                .try_reserve_exact(bytes.len())
                .map_err(|_| Error::Capacity)?;
            compact.extend_from_slice(bytes);
            Storage::Compact(compact)
        };
        Ok(Some(Self {
            storage,
            unread: 0..bytes.len(),
        }))
    }

    pub(super) fn bytes(&self) -> &[u8] {
        let storage: &[u8] = match &self.storage {
            Storage::Inline(bytes) => bytes,
            Storage::Compact(bytes) | Storage::Window { bytes, .. } => bytes,
        };
        &storage[self.unread.clone()]
    }

    pub(super) fn consume(&mut self, bytes: usize, scratch: &mut Scratch) -> bool {
        self.unread.start += bytes;
        if !self.unread.is_empty() {
            return false;
        }
        self.unread = 0..0;
        if let Storage::Window { bytes, .. } = &mut self.storage {
            scratch.recycle(mem::take(bytes));
        }
        true
    }

    pub(super) fn trim_idle(&mut self, scratch: &mut Scratch) {
        let Storage::Window { bytes, compactable } = &mut self.storage else {
            return;
        };
        if !*compactable || self.unread.len() > bytes.capacity() / 2 {
            return;
        }
        // Try to compact once per retained window. Refusal keeps the original
        // cursor and repeated blocked polls do not retry the allocation.
        *compactable = false;
        if let Ok(Some(compact)) = Self::retain(&bytes[self.unread.clone()]) {
            scratch.recycle(mem::take(bytes));
            *self = compact;
        }
    }
}

#[derive(Default)]
pub(crate) struct Scratch(Option<Vec<u8>>);

impl Scratch {
    pub(super) fn poll_read(
        &mut self,
        cx: &mut Context<'_>,
        socket: &mut Connection,
    ) -> Poll<Result<Option<Pending>, HostError>> {
        let mut storage = if let Some(window) = self.0.take() {
            window
        } else {
            // Readiness can be spurious. Confirm input before allocating the
            // window, without consuming bytes if allocation fails.
            if !ready!(socket.poll_has_input(cx)).map_err(HostError::Peer)? {
                return Poll::Ready(Ok(None));
            }
            allocate_window()?
        };
        let mut buf = ReadBuf::new(&mut storage);
        let result = match Pin::new(socket).poll_read(cx, &mut buf) {
            Poll::Ready(Ok(())) => {
                let n = buf.filled().len();
                if n != 0 {
                    return Poll::Ready(Ok(Some(Pending {
                        storage: Storage::Window {
                            bytes: storage,
                            compactable: true,
                        },
                        unread: 0..n,
                    })));
                }
                Poll::Ready(Ok(None))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(HostError::Peer(error))),
            Poll::Pending => Poll::Pending,
        };
        self.recycle(storage);
        result
    }

    fn recycle(&mut self, storage: Vec<u8>) {
        if self.0.is_none() {
            self.0 = Some(storage);
        }
    }
}

fn allocate_window() -> Result<Vec<u8>, Error> {
    let mut storage = Vec::new();
    storage
        .try_reserve_exact(MAX_RECORD)
        .map_err(|_| Error::Capacity)?;
    storage.resize(MAX_RECORD, 0);
    Ok(storage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, time::Duration};
    use tokio::io::AsyncWriteExt;

    #[test]
    fn preamble_stays_inline_until_its_original_bytes_are_consumed()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut pending = Pending::retain(b"head")?.ok_or("missing preamble")?;
        let mut scratch = Scratch::default();
        assert!(matches!(&pending.storage, Storage::Inline(_)));
        assert_eq!(pending.bytes(), b"head");
        assert!(!pending.consume(1, &mut scratch));
        pending.trim_idle(&mut scratch);
        assert_eq!(pending.bytes(), b"ead");
        assert!(pending.consume(3, &mut scratch));
        assert!(pending.bytes().is_empty());
        assert!(scratch.0.is_none());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn blocked_peer_keeps_only_its_unread_tail_and_returns_the_window()
    -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let mut window = allocate_window()?;
            let original = window.as_ptr();
            let read = b"previous recordoriginal suffix retained after one record";
            window[..read.len()].copy_from_slice(read);
            let mut pending = Pending {
                storage: Storage::Window { bytes: window, compactable: true },
                unread: 0..read.len(),
            };
            let mut scratch = Scratch::default();
            if pending.consume(b"previous record".len(), &mut scratch) {
                return Err("the input must still have a buffered suffix".into());
            }
            pending.trim_idle(&mut scratch);
            let tail = b"original suffix retained after one record";
            if !matches!(&pending.storage, Storage::Compact(bytes) if bytes.capacity() == tail.len())
                || pending.bytes() != tail
            {
                return Err("the blocked peer did not keep exactly its unread bytes".into());
            }

            let (second, mut sender) = crate::test_support::pair().await?;
            let mut second = Connection::from_tcp(second);
            sender.write_all(b"x").await?;
            let other = poll_fn(|cx| scratch.poll_read(cx, &mut second))
                .await?
                .ok_or("the second socket closed before reading input")?;
            let tail_address = pending.bytes().as_ptr();
            pending.trim_idle(&mut scratch);
            if !std::ptr::eq(other.bytes().as_ptr(), original)
                || other.bytes() != b"x"
                || pending.bytes() != tail
                || !std::ptr::eq(pending.bytes().as_ptr(), tail_address)
            {
                return Err("window reuse interfered with the blocked peer's input".into());
            }
            Ok(())
        })
        .await?
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shared_window_keeps_each_original_unread_tail()
    -> Result<(), Box<dyn std::error::Error>> {
        tokio::time::timeout(Duration::from_secs(2), async {
            let (a, mut alice) = crate::test_support::pair().await?;
            let (b, mut bob) = crate::test_support::pair().await?;
            let (mut a, mut b) = (Connection::from_tcp(a), Connection::from_tcp(b));
            let mut scratch = Scratch::default();
            let wait = poll_fn(|cx| Poll::Ready(scratch.poll_read(cx, &mut a))).await;
            if !wait.is_pending() || scratch.0.is_some() {
                return Err("idle communicator allocated a native read window".into());
            }
            alice.write_all(b"a").await?;
            let mut first = poll_fn(|cx| scratch.poll_read(cx, &mut a))
                .await?
                .ok_or("first socket returned EOF")?;
            let first_window = first.bytes().as_ptr();
            bob.write_all(b"b").await?;
            let mut second = poll_fn(|cx| scratch.poll_read(cx, &mut b))
                .await?
                .ok_or("second socket returned EOF")?;
            if first.bytes() != b"a" || second.bytes() != b"b" || !first.consume(1, &mut scratch) {
                return Err("another socket changed the retained input".into());
            }
            alice.write_all(b"c").await?;
            let mut next = poll_fn(|cx| scratch.poll_read(cx, &mut a))
                .await?
                .ok_or("first socket closed before its second read")?;
            if !std::ptr::eq(next.bytes().as_ptr(), first_window)
                || next.bytes() != b"c"
                || second.bytes() != b"b"
            {
                return Err("read window was not reused without disturbing pending input".into());
            }
            if !next.consume(1, &mut scratch)
                || !second.consume(1, &mut scratch)
                || !scratch
                    .0
                    .as_ref()
                    .is_some_and(|window| std::ptr::eq(window.as_ptr(), first_window))
            {
                return Err("the shared pool replaced the original spare read window".into());
            }
            Ok(())
        })
        .await?
    }
}
