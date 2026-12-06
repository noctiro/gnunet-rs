//! Incremental standard GNUnet frame stream; never a private length envelope.
use core::{
    num::NonZeroUsize,
    task::{Poll, ready},
};
use gnunet_types::Error;
use gnunet_wire::official::{HEADER_LEN, MessageHeader};
use zeroize::Zeroize;

mod storage;
pub use storage::Slot;
use storage::Storage;

/// Exact progress on the caller's original input suffix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    /// Bytes copied from this input; every remaining byte remains caller-owned.
    pub consumed: usize,
    /// One complete original frame is held until explicit release.
    pub ready: bool,
}
/// One bounded receive slot with a held frame and any bytes from the same read.
/// A held frame blocks further reads until the consumer releases it.
pub struct Decoder<'buf> {
    storage: Storage<'buf>,
    start: usize,
    end: usize,
    expected: Option<NonZeroUsize>,
    limit: usize,
}
impl<'buf> Decoder<'buf> {
    /// Buffer must hold a whole admitted frame. Failure changes no input.
    pub fn new(buffer: &'buf mut [u8], limit: usize) -> Result<Self, Error> {
        Self::new_in(&mut Some(Slot::borrowed(buffer)), limit)
    }
    pub(crate) fn validated(slot: Slot<'buf>, limit: usize) -> Self {
        Self {
            storage: Storage::new(slot),
            start: 0,
            end: 0,
            expected: None,
            limit,
        }
    }
    /// Retain the caller's original loan on every admission failure. Validate
    /// before the last take; assembly after successful take cannot fail.
    pub fn new_in(loan: &mut Option<Slot<'buf>>, limit: usize) -> Result<Self, Error> {
        loan.as_ref().ok_or(Error::InvalidInput)?.validate(limit)?;
        match loan.take() {
            Some(slot) => Ok(Self::validated(slot, limit)),
            None => Err(Error::InvalidInput),
        }
    }
    /// Consume at most the current frame; arbitrary transport segmentation and
    /// multiple frames per read are supported without dropping the suffix.
    pub fn push(&mut self, input: &[u8]) -> Result<Progress, Error> {
        let mut ready = self.inspect()?;
        let mut consumed = 0;
        while consumed < input.len() && !ready {
            let missing = self.expected.map_or(HEADER_LEN, NonZeroUsize::get) - self.buffered();
            let window = self.writable();
            let count = missing.min(input.len() - consumed).min(window.len());
            window[..count].copy_from_slice(&input[consumed..consumed + count]);
            self.end += count;
            consumed += count;
            ready = self.inspect()?;
        }
        Ok(Progress { consumed, ready })
    }
    // A native reader can write directly into the slab. Keep any read-ahead
    // behind the frame and wait for its release before exposing the next one.
    pub(crate) fn poll_read<E: From<Error>>(
        &mut self,
        read: impl FnOnce(&mut [u8]) -> Poll<Result<usize, E>>,
    ) -> Poll<Result<Option<Progress>, E>> {
        if self.inspect()? {
            return Poll::Ready(Ok(Some(Progress {
                consumed: 0,
                ready: true,
            })));
        }
        let window = self.writable();
        let capacity = window.len();
        let count = ready!(read(window))?;
        if count > capacity {
            return Poll::Ready(Err(Error::InvalidInput.into()));
        }
        if count == 0 {
            return Poll::Ready(Ok(None));
        }
        self.end += count;
        Poll::Ready(Ok(Some(Progress {
            consumed: count,
            ready: self.inspect()?,
        })))
    }

    fn inspect(&mut self) -> Result<bool, Error> {
        let buffered = self.buffered();
        if let Some(size) = self.expected {
            return Ok(size.get() <= buffered);
        }
        if buffered < HEADER_LEN {
            return Ok(false);
        }
        let size = MessageHeader::decode(&self.storage.bytes()[self.start..self.end])?.size();
        let size = NonZeroUsize::new(size).ok_or(Error::InvalidInput)?;
        if size.get() > self.limit {
            return Err(Error::TooLarge);
        }
        #[cfg(feature = "alloc")]
        self.storage.prepare_frame(size.get(), self.limit)?;
        self.expected = Some(size);
        Ok(size.get() <= buffered)
    }

    fn writable(&mut self) -> &mut [u8] {
        // If even this frame cannot fit at its current offset, reclaim the
        // released prefix before asking the provider for a short read.
        let bytes = self.storage.bytes_mut();
        let limit = self.limit.min(bytes.len());
        if self.expected.map_or(HEADER_LEN, NonZeroUsize::get) > limit - self.start {
            let buffered = self.end - self.start;
            bytes.copy_within(self.start..self.end, 0);
            bytes[self.start.max(buffered)..self.end].zeroize();
            self.start = 0;
            self.end = buffered;
        }
        &mut bytes[self.end..limit]
    }
    /// Exact original complete frame, not proof of peer authenticity.
    pub fn frame(&self) -> Result<&[u8], Error> {
        let end = self.frame_end().ok_or(Error::NotReady)?;
        // The header was checked before setting the expected extent.
        Ok(&self.storage.bytes()[self.start..end])
    }
    /// Actual consumer copied/admitted the original frame; release its bytes.
    /// Returned byte count is local reclamation, not a remote FC/ACK receipt.
    pub fn release(&mut self) -> Result<usize, Error> {
        let end = self.frame_end().ok_or(Error::NotReady)?;
        let released = end - self.start;
        self.storage.bytes_mut()[self.start..end].zeroize();
        self.expected = None;
        self.start = end;
        if self.start == self.end {
            self.start = 0;
            self.end = 0;
        }
        Ok(released)
    }
    /// Stream FIN is valid only at a complete frame boundary. A held full frame
    /// can still be delivered after FIN. Drain any read-ahead before closing.
    pub fn finish(&self) -> Result<(), Error> {
        if self.buffered() == 0 {
            return Ok(());
        }
        match self.frame_end() {
            Some(end) if end == self.end => Ok(()),
            Some(_) => Err(Error::NotReady),
            None => Err(Error::Truncated),
        }
    }
    /// Return the original slot. Wipe a borrowed slab or wipe and free a
    /// deferred allocation. No stream close or consumer completion is implied.
    pub fn recycle(self) -> Slot<'buf> {
        self.storage.recycle()
    }
    /// Bytes still owned by the parser, including any read-ahead.
    pub const fn buffered(&self) -> usize {
        self.end - self.start
    }
    /// True only when all declared original bytes are present.
    pub fn ready(&self) -> bool {
        self.frame_end().is_some()
    }

    fn frame_end(&self) -> Option<usize> {
        self.expected
            .map(NonZeroUsize::get)
            .filter(|&len| len <= self.buffered())
            .map(|len| self.start + len)
    }
    /// Clock-free source retirement, with no invented consumer completion.
    pub fn clear(&mut self) {
        self.storage.bytes_mut()[self.start..self.end].zeroize();
        self.start = 0;
        self.end = 0;
        self.expected = None;
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn header_only_frames_leave_the_slab_deferred() -> Result<(), Error> {
        const HEADER_ONLY: [u8; HEADER_LEN] = [0, 4, 0, 1];
        const BODY_FRAME: [u8; HEADER_LEN + 1] = [0, 5, 0, 2, 42];
        let mut decoder = Decoder::new_in(&mut Some(Slot::lazy()), 12)?;

        for _ in 0..2 {
            assert!(decoder.push(&HEADER_ONLY)?.ready);
            assert!(matches!(decoder.storage, Storage::Header(_)));
            assert_eq!(decoder.frame()?, HEADER_ONLY);
            assert_eq!(decoder.release()?, HEADER_LEN);
        }

        let mut input = BODY_FRAME.into_iter().chain(HEADER_ONLY);
        let mut read = |window: &mut [u8]| {
            let mut count = 0;
            for (out, byte) in window.iter_mut().zip(&mut input) {
                *out = byte;
                count += 1;
            }
            Poll::Ready(Ok::<_, Error>(count))
        };
        assert!(matches!(
            decoder.poll_read(&mut read),
            Poll::Ready(Ok(Some(_)))
        ));
        assert!(matches!(decoder.storage, Storage::Owned(_)));
        assert!(matches!(decoder.poll_read(read), Poll::Ready(Ok(Some(_)))));
        assert_eq!(decoder.frame()?, BODY_FRAME);
        assert_eq!(decoder.release()?, BODY_FRAME.len());
        assert_eq!(decoder.buffered(), HEADER_LEN);
        assert!(decoder.push(&[])?.ready);
        assert_eq!(decoder.frame()?, HEADER_ONLY);
        Ok(())
    }

    #[test]
    fn deferred_slot_allocates_when_a_header_admits_a_body() -> Result<(), Error> {
        const LIMIT: usize = 12;
        let mut loan = Some(Slot::lazy());
        let mut decoder = Decoder::new_in(&mut loan, LIMIT)?;
        assert!(loan.is_none());
        assert_eq!(decoder.poll_read::<Error>(|_| Poll::Pending), Poll::Pending);
        assert!(matches!(decoder.storage, Storage::Header(_)));
        assert_eq!(decoder.push(&[0, 13, 0, 1]), Err(Error::TooLarge));
        assert!(matches!(decoder.storage, Storage::Header(_)));
        decoder.clear();

        let mut input: &[u8] = &[0, 6, 0, 1, 42, 43, 0, 4, 0, 2];
        let mut read = |window: &mut [u8]| {
            let (bytes, rest) = input.split_at(input.len().min(window.len()).min(2));
            window[..bytes.len()].copy_from_slice(bytes);
            input = rest;
            Poll::Ready(Ok::<_, Error>(bytes.len()))
        };
        assert_eq!(
            decoder.poll_read(&mut read),
            Poll::Ready(Ok(Some(Progress {
                consumed: 2,
                ready: false
            })))
        );
        assert!(matches!(decoder.storage, Storage::Header(_)));
        assert_eq!(
            decoder.poll_read(&mut read),
            Poll::Ready(Ok(Some(Progress {
                consumed: 2,
                ready: false
            })))
        );
        assert!(matches!(decoder.storage, Storage::Owned(ref slab) if slab.len() == LIMIT));
        let allocation = decoder.storage.bytes().as_ptr();
        assert_eq!(
            decoder.poll_read(read),
            Poll::Ready(Ok(Some(Progress {
                consumed: 2,
                ready: true
            })))
        );
        assert_eq!(decoder.frame()?, &[0, 6, 0, 1, 42, 43]);
        assert_eq!(
            decoder.poll_read::<Error>(|_| Poll::Ready(Err(Error::Conflict))),
            Poll::Ready(Ok(Some(Progress {
                consumed: 0,
                ready: true
            })))
        );
        assert_eq!(decoder.release()?, 6);
        assert!(decoder.push(input)?.ready);
        assert_eq!(decoder.frame()?, &[0, 4, 0, 2]);
        assert_eq!(decoder.storage.bytes().as_ptr(), allocation);
        assert_eq!(decoder.release()?, 4);
        decoder.finish()?;

        loan = Some(decoder.recycle());
        assert!(matches!(
            Decoder::new_in(&mut loan, LIMIT)?.storage,
            Storage::Header(_)
        ));
        Ok(())
    }
}
