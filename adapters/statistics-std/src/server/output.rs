//! One session's retained output bytes and original write cursor.

use gnunet_types::Error;

#[derive(Default)]
pub(super) struct Output {
    bytes: Vec<u8>,
    written: usize,
}

// An encoder gets only the unpublished suffix. Its reservation is discarded
// even if the encoder unwinds after writing part of a frame.
struct Tail<'a> {
    bytes: &'a mut Vec<u8>,
    published: usize,
}

impl Drop for Tail<'_> {
    fn drop(&mut self) {
        self.bytes.truncate(self.published);
    }
}

impl Output {
    pub(super) fn capacity(&self) -> usize {
        self.bytes.capacity()
    }

    pub(super) fn pending(&self) -> &[u8] {
        &self.bytes[self.written..]
    }

    pub(super) fn advance(&mut self, count: usize) {
        self.written += count;
        if self.written == self.bytes.len() {
            self.bytes.clear();
            self.written = 0;
        }
    }

    /// Reclaim a drained buffer that is too large to keep for another burst.
    pub(super) fn trim_empty(&mut self, reuse_bytes: usize) {
        if self.bytes.is_empty() && self.capacity() > reuse_bytes {
            self.bytes = Vec::new();
        }
    }

    pub(super) fn required(&self, size: usize, maximum: usize) -> Result<usize, Error> {
        let required = self
            .pending()
            .len()
            .checked_add(size)
            .ok_or(Error::Overflow)?;
        if required > maximum {
            return Err(Error::Capacity);
        }
        Ok(required)
    }

    /// Rebase the pending bytes into the allocated replacement. The current
    /// queue stays live until the caller publishes the complete replacement.
    pub(super) fn replacement(&self, mut bytes: Vec<u8>) -> Self {
        bytes.extend_from_slice(self.pending());
        Self { bytes, written: 0 }
    }

    /// Encode only inside the reserved tail. Reclaim the written prefix only
    /// when that is necessary to make room. The unsent bytes stay live even
    /// after a codec refusal, regardless of their offset in the allocation.
    pub(super) fn append(
        &mut self,
        size: usize,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<(), Error> {
        let required = self.required(size, self.capacity())?;
        if size > self.capacity() - self.bytes.len() {
            self.bytes.copy_within(self.written.., 0);
            self.bytes.truncate(required - size);
            self.written = 0;
        }
        let start = self.bytes.len();
        let mut tail = Tail {
            bytes: &mut self.bytes,
            published: start,
        };
        tail.bytes.resize(start + size, 0);
        if encode(&mut tail.bytes[start..])? != size {
            return Err(Error::Conflict);
        }
        tail.published = tail.bytes.len();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn append_reuses_tail_before_compacting_a_partial_write() {
        let mut queue = Output::default();
        let backing = Vec::with_capacity(12);
        let capacity = backing.capacity();
        queue = queue.replacement(backing);
        let append = |queue: &mut Output, bytes: &[u8]| {
            queue.append(bytes.len(), |tail| {
                tail.copy_from_slice(bytes);
                Ok(bytes.len())
            })
        };
        assert_eq!(append(&mut queue, b"first!!"), Ok(()));
        queue.advance(5);
        assert_eq!(append(&mut queue, b"next"), Ok(()));
        assert_eq!(queue.written, 5);
        assert_eq!(queue.pending(), b"!!next");

        let moved = vec![b'x'; capacity - 10];
        assert_eq!(append(&mut queue, &moved), Ok(()));
        assert_eq!(queue.written, 0);
        assert_eq!(&queue.pending()[..6], b"!!next");
        assert_eq!(&queue.pending()[6..], &moved);
        assert_eq!(queue.capacity(), capacity);
    }

    #[test]
    fn refused_output_preserves_the_exact_unsent_bytes_and_reservation() {
        let mut queue = Output::default().replacement(Vec::with_capacity(8));
        let capacity = queue.capacity();
        assert_eq!(
            queue.append(capacity - 1, |out| {
                out.fill(7);
                Ok(out.len())
            }),
            Ok(())
        );
        queue.advance(capacity - 3);
        assert_eq!(queue.required(capacity - 1, capacity), Err(Error::Capacity));
        assert_eq!(
            queue.append(2, |out| {
                out.fill(9);
                Err(Error::InvalidInput)
            }),
            Err(Error::InvalidInput)
        );
        assert_eq!(queue.pending(), &[7, 7]);
        assert_eq!(queue.capacity(), capacity);
        assert_eq!(
            queue.append(2, |out| {
                out.fill(5);
                Ok(1)
            }),
            Err(Error::Conflict)
        );
        assert_eq!(queue.pending(), &[7, 7]);
        assert_eq!(
            queue.append(2, |out| {
                out.fill(3);
                Ok(2)
            }),
            Ok(())
        );
        assert_eq!(queue.pending(), &[7, 7, 3, 3]);
    }
}
