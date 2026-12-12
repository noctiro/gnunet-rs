//! Access and ownership transfer at a completed receive boundary.

use super::{Body, FrameReader, HEADER_BYTES, Phase, layout::cache_capacity};
use gnunet_types::Error;
use gnunet_wire::official::{FrameBuffer, FrameInput, MessageHeader, OwnedFrame};
use std::mem;
use tokio::io::AsyncRead;
use zeroize::Zeroize;

#[derive(Clone, Copy)]
pub(super) enum Complete {
    Header,
    Body { size: u16, body: Body },
}

impl Complete {
    pub(super) fn size(self) -> u16 {
        match self {
            Self::Header => HEADER_BYTES,
            Self::Body { size, .. } => size,
        }
    }
}

struct Transfer<'a> {
    phase: &'a mut Phase,
    buffer: &'a mut FrameBuffer,
}

impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        // A detached ready buffer advances even if its consumer unwinds.
        if self.buffer.is_empty() {
            *self.phase = Phase::Header(0);
        }
    }
}

struct Release<'a, R: AsyncRead + Unpin>(&'a mut FrameReader<R>);

impl<R: AsyncRead + Unpin> Drop for Release<'_, R> {
    fn drop(&mut self) {
        self.0.release();
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    /// Borrow the retained frame until the owner releases it.
    #[must_use]
    pub fn frame(&self) -> Option<&[u8]> {
        match self.phase {
            Phase::Ready(Complete::Header) => Some(&*self.header),
            Phase::Ready(Complete::Body { body, .. }) => Some(self.backing.get(body).bytes()),
            _ => None,
        }
    }

    pub(in crate::framing) fn frame_mut(&mut self) -> Option<&mut [u8]> {
        match self.phase {
            Phase::Ready(Complete::Header) => Some(&mut *self.header),
            Phase::Ready(Complete::Body { body, .. }) => {
                Some(self.backing.get_mut(body).bytes_mut())
            }
            _ => None,
        }
    }

    /// Wipe the complete frame and begin the next header. Partial input stays live.
    pub fn release(&mut self) -> bool {
        let Some(frame) = self.frame_mut() else {
            return false;
        };
        frame.zeroize();
        self.phase = Phase::Header(0);
        true
    }

    /// Visit and release the current complete frame, even if the visitor unwinds.
    /// Partial input remains in place and does not call the visitor.
    pub fn consume_frame<T>(&mut self, consume: impl FnOnce(&[u8]) -> T) -> Option<T> {
        self.consume_frame_mut(|frame| consume(frame))
    }

    pub(in crate::framing) fn consume_frame_mut<T>(
        &mut self,
        consume: impl FnOnce(&mut [u8]) -> T,
    ) -> Option<T> {
        let ready = Release(self);
        ready.0.frame_mut().map(consume)
    }

    pub(in crate::framing) fn consume_frame_input<T>(
        &mut self,
        consume: impl FnOnce(FrameInput<'_>) -> T,
    ) -> Option<T> {
        let ready = Release(self);
        ready.0.with_frame_input(consume)
    }

    /// Move a completed cached body without allocating or copying if its whole
    /// backing fits. Other input stays on the original stream.
    #[must_use]
    pub fn take_cached_frame(&mut self, capacity_limit: usize) -> Option<OwnedFrame> {
        self.cached_frame_size()?;
        let cached = self.backing.get_mut(Body::Cached);
        if cached.retained_bytes() > capacity_limit {
            return None;
        }
        self.phase = Phase::Header(0);
        Some(mem::take(cached).freeze())
    }

    pub(in crate::framing) fn take_body_frame(&mut self) -> Option<OwnedFrame> {
        let Phase::Ready(Complete::Body { body, .. }) = self.phase else {
            return None;
        };
        self.phase = Phase::Header(0);
        Some(mem::take(self.backing.get_mut(body)).freeze())
    }

    pub(in crate::framing) fn recycle_body_frame(&mut self, frame: OwnedFrame) {
        let Ok(header) = MessageHeader::decode(frame.bytes()) else {
            return;
        };
        let limit = self.frame_limit();
        if header.size() != frame.len() || !(super::HEADER_LEN + 1..=limit).contains(&frame.len()) {
            return;
        }
        let body = if self.storage.headroom(header, limit).is_some() {
            Body::Transferable
        } else {
            Body::Cached
        };
        self.recycle(body, frame);
    }

    pub(in crate::framing) fn recycle_payload(&mut self, payload: OwnedFrame) {
        self.recycle(Body::Transferable, payload);
    }

    fn recycle(&mut self, body: Body, frame: OwnedFrame) {
        if matches!(self.phase, Phase::Header(0)) {
            self.backing.recycle(body, frame, self.frame_limit());
        }
    }

    fn cached_frame_size(&self) -> Option<usize> {
        match self.phase {
            Phase::Ready(Complete::Body {
                size,
                body: Body::Cached,
            }) => Some(usize::from(size)),
            _ => None,
        }
    }

    pub(in crate::framing) fn with_frame_input<T>(
        &mut self,
        use_frame: impl FnOnce(FrameInput<'_>) -> T,
    ) -> Option<T> {
        if let Phase::Ready(Complete::Body {
            body: Body::Transferable,
            ..
        }) = self.phase
        {
            return Some(Self::offer(
                &mut self.phase,
                self.backing.get_mut(Body::Transferable),
                use_frame,
            ));
        }
        Some(use_frame(self.frame()?.into()))
    }

    pub(in crate::framing) fn with_retainable_frame_input<T>(
        &mut self,
        capacity_limit: usize,
        use_frame: impl FnOnce(FrameInput<'_>) -> T,
    ) -> Option<T> {
        if let Some(size) = self.cached_frame_size()
            && self.backing.get(Body::Cached).retained_bytes()
                <= cache_capacity(size, capacity_limit)
        {
            return Some(Self::offer(
                &mut self.phase,
                self.backing.get_mut(Body::Cached),
                use_frame,
            ));
        }
        self.with_frame_input(use_frame)
    }

    fn offer<T>(
        phase: &mut Phase,
        buffer: &mut FrameBuffer,
        use_frame: impl FnOnce(FrameInput<'_>) -> T,
    ) -> T {
        let transfer = Transfer { phase, buffer };
        use_frame(transfer.buffer.input())
    }

    /// Take complete input and advance its original cursor.
    ///
    /// The limit covers the full allocation. Partial input returns `None`.
    ///
    /// # Errors
    /// Capacity refusal leaves the complete input available.
    pub fn try_take_frame(&mut self, capacity_limit: usize) -> Result<Option<OwnedFrame>, Error> {
        Ok(self
            .try_retain_frame(capacity_limit, |_, _| Ok(()))?
            .map(|(frame, ())| frame))
    }

    /// Admit and transfer complete input, copying only if the allocation cannot
    /// be moved. A reused cache moves only if it fits the receiver's budget and
    /// is no larger than a fresh cache for the current frame. Admission receives
    /// the visible frame and the actual retained capacity of the offered backing.
    ///
    /// # Errors
    /// Capacity or admission refusal leaves the original bytes and cursor intact.
    pub(in crate::framing) fn try_retain_frame<T>(
        &mut self,
        capacity_limit: usize,
        admit: impl FnOnce(&[u8], usize) -> Result<T, Error>,
    ) -> Result<Option<(OwnedFrame, T)>, Error> {
        let retained = self
            .with_retainable_frame_input(capacity_limit, |mut input| {
                input.try_retain_with(capacity_limit, admit)
            })
            .transpose()?;
        if retained.is_some() {
            self.release();
        }
        Ok(retained)
    }
}
