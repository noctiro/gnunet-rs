//! Bounded storage for HTTP entity bytes delivered by the decoder.

use crate::Fault;
use zeroize::Zeroizing;

pub(super) struct BodyBuffer {
    bytes: Zeroizing<Vec<u8>>,
    limit: usize,
}

impl BodyBuffer {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            limit,
        }
    }

    pub(super) fn append(&mut self, chunk: &[u8]) -> Result<(), Fault> {
        let length = self
            .bytes
            .len()
            .checked_add(chunk.len())
            .ok_or(Fault::Overflow)?;
        if length > self.limit {
            return Err(Fault::Capacity);
        }
        let capacity = self.bytes.capacity();
        if length > capacity {
            let target = length.max(capacity.saturating_mul(2).min(self.limit));
            let mut next = Zeroizing::new(Vec::new());
            next.try_reserve_exact(target)
                .map_err(|_| Fault::Capacity)?;
            if next.capacity() > self.limit {
                return Err(Fault::Capacity);
            }
            next.extend_from_slice(&self.bytes);
            // Replacing the owner wipes its old allocation. Growing the
            // original Vec with realloc could leave a plaintext copy behind.
            self.bytes = next;
        }
        self.bytes.extend_from_slice(chunk);
        Ok(())
    }

    pub(super) fn into_bytes(self) -> Zeroizing<Vec<u8>> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_and_short_bodies_do_not_reserve_the_response_limit() {
        let mut empty = BodyBuffer::new(500_000);
        assert_eq!(empty.append(b""), Ok(()));
        assert_eq!(empty.into_bytes().capacity(), 0);

        let mut body = BodyBuffer::new(500_000);
        assert_eq!(body.append(b"small"), Ok(()));
        let bytes = body.into_bytes();
        assert_eq!(&bytes[..], b"small");
        assert!(bytes.capacity() < 64);
    }

    #[test]
    fn crossing_the_limit_does_not_replace_already_delivered_bytes() {
        let mut body = BodyBuffer::new(13);
        assert_eq!(body.append(b"abc"), Ok(()));
        assert_eq!(body.append(b"defg"), Ok(()));
        assert_eq!(body.append(b"1234567"), Err(Fault::Capacity));
        assert_eq!(body.append(b"hijklm"), Ok(()));
        let bytes = body.into_bytes();
        assert_eq!(&bytes[..], b"abcdefghijklm");
        assert_eq!(bytes.capacity(), 13);
    }
}
