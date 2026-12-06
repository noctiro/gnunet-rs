//! Admission and storage for one HTTP/3 receive body.
use crate::ClaimedPeer;
use gnunet_types::Error;
use zeroize::Zeroize;

#[cfg(feature = "alloc")]
use {alloc::vec::Vec, zeroize::Zeroizing};

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Mode {
    Empty,
    Identity,
    Frame,
    OptionalFrame,
}

/// The decoded headers and stream purpose fix the bound before any DATA.
#[derive(Clone, Copy)]
pub(super) struct Spec {
    mode: Mode,
    declared: Option<u16>,
    limit: u16,
}

impl Spec {
    pub(super) fn new(mode: Mode, declared: Option<usize>, max_body: usize) -> Result<Self, Error> {
        if declared.is_some_and(|n| n > max_body) {
            return Err(Error::TooLarge);
        }
        if mode == Mode::Identity && declared.is_some_and(|n| n != ClaimedPeer::WIRE_BYTES) {
            return Err(Error::Malformed);
        }
        let max = match mode {
            Mode::Empty => 0,
            Mode::Identity => ClaimedPeer::WIRE_BYTES,
            Mode::Frame | Mode::OptionalFrame => max_body,
        };
        Ok(Self {
            mode,
            limit: u16::try_from(max.min(declared.unwrap_or(max))).map_err(|_| Error::TooLarge)?,
            declared: declared
                .map(u16::try_from)
                .transpose()
                .map_err(|_| Error::TooLarge)?,
        })
    }

    pub(super) const fn mode(self) -> Mode {
        self.mode
    }

    pub(super) fn limit(self) -> usize {
        usize::from(self.limit)
    }

    pub(super) fn matches_extent(self, bytes: usize) -> bool {
        self.declared.is_none_or(|n| usize::from(n) == bytes)
    }
}

pub(super) enum Receive {
    AwaitingHeaders,
    Receiving(Spec),
    Complete(Mode),
    Consumed,
}

pub(super) enum Body<'buf> {
    Borrowed {
        buffer: &'buf mut [u8],
        len: usize,
    },
    #[cfg(feature = "alloc")]
    Deferred {
        capacity: u16,
        buffer: Zeroizing<Vec<u8>>,
    },
}

impl<'buf> Body<'buf> {
    pub(super) fn borrowed(buffer: &'buf mut [u8]) -> Self {
        Self::Borrowed { buffer, len: 0 }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn deferred(capacity: u16) -> Self {
        Self::Deferred {
            capacity,
            buffer: Zeroizing::new(Vec::new()),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Borrowed { buffer, .. } => buffer.len(),
            #[cfg(feature = "alloc")]
            Self::Deferred { capacity, .. } => usize::from(*capacity),
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed { buffer, len } => &buffer[..*len],
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => buffer,
        }
    }

    pub(super) fn append(&mut self, bytes: &[u8], limit: usize) -> Result<(), Error> {
        let end = self
            .bytes()
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::Overflow)?;
        if end > limit || limit > self.capacity() {
            return Err(Error::TooLarge);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        match self {
            Self::Borrowed { buffer, len } => {
                buffer[*len..end].copy_from_slice(bytes);
                *len = end;
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => {
                if buffer.capacity() < limit {
                    // The checked limit stays fixed through this body. Grow
                    // only on its first nonempty DATA, while storage is clean.
                    if !buffer.is_empty() {
                        return Err(Error::Conflict);
                    }
                    buffer
                        .try_reserve_exact(limit)
                        .map_err(|_| Error::Capacity)?;
                    if buffer.capacity() != limit {
                        *buffer = Zeroizing::new(Vec::new());
                        return Err(Error::Capacity);
                    }
                }
                buffer.extend_from_slice(bytes);
            }
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) -> usize {
        match self {
            Self::Borrowed { buffer, len } => {
                buffer[..*len].zeroize();
                core::mem::take(len)
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => {
                let len = buffer.len();
                buffer.as_mut_slice().zeroize();
                buffer.clear();
                len
            }
        }
    }

    pub(super) fn recycle(&mut self) {
        match self {
            Self::Borrowed { buffer, len } => {
                buffer.zeroize();
                *len = 0;
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => *buffer = Zeroizing::new(Vec::new()),
        }
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;

    #[test]
    fn deferred_storage_grows_between_bodies_and_rejects_on_the_current_limit() -> Result<(), Error>
    {
        let mut body = Body::deferred(1452);
        let retained = |body: &Body<'_>| match body {
            Body::Deferred { buffer, .. } => buffer.capacity(),
            Body::Borrowed { .. } => 0,
        };

        assert_eq!(body.append(&[0; 33], 32), Err(Error::TooLarge));
        assert_eq!(retained(&body), 0);
        body.append(&[7; 16], 32)?;
        assert_eq!(retained(&body), 32);
        assert_eq!(body.append(&[9; 17], 32), Err(Error::TooLarge));
        body.append(&[8; 16], 32)?;
        assert_eq!(&body.bytes()[..16], &[7; 16]);
        assert_eq!(&body.bytes()[16..], &[8; 16]);
        assert_eq!(body.clear(), 32);

        body.append(&[6; 64], 64)?;
        assert_eq!(retained(&body), 64);
        assert_eq!(body.clear(), 64);
        assert_eq!(body.append(&[0; 7], 6), Err(Error::TooLarge));
        body.append(&[5; 6], 6)?;
        assert_eq!(body.bytes(), &[5; 6]);
        assert_eq!(retained(&body), 64);
        Ok(())
    }
}

impl Drop for Body<'_> {
    fn drop(&mut self) {
        match self {
            Self::Borrowed { buffer, .. } => buffer.zeroize(),
            #[cfg(feature = "alloc")]
            Self::Deferred { .. } => {}
        }
    }
}
