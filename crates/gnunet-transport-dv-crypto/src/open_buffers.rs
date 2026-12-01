//! Storage for borrowed opens and the resulting authenticated receipts.

use core::{fmt, mem, ops::Range};
use gnunet_session_crypto::aead::Payload;
use gnunet_transport::dv;
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use gnunet_wire::official::{FrameBuffer, FrameInput};
use zeroize::Zeroize;

pub(super) enum PlaintextBuffer<'out> {
    Borrowed(Scratch<'out>, Range<usize>),
    #[cfg(feature = "alloc")]
    Owned {
        frame: FrameBuffer,
        original_capacity: usize,
    },
}

impl<'out> PlaintextBuffer<'out> {
    #[cfg(feature = "alloc")]
    pub(super) fn owned(mut frame: FrameBuffer, prefix: usize) -> Result<Self, Error> {
        let original_capacity = frame.retained_bytes();
        frame.remove_after_prefix(0, prefix)?;
        Ok(Self::Owned {
            frame,
            original_capacity,
        })
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes, message) => &bytes.0[message.clone()],
            #[cfg(feature = "alloc")]
            Self::Owned { frame, .. } => frame.bytes(),
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn input(&mut self) -> Result<FrameInput<'_>, Error> {
        match self {
            Self::Borrowed(bytes, message) => Ok((&bytes.0[message.clone()]).into()),
            Self::Owned { frame, .. } if !frame.is_empty() => Ok(frame.input()),
            Self::Owned { .. } => Err(Error::Stale),
        }
    }

    pub(super) fn release(self) -> ReleasedBuffer<'out> {
        match self {
            Self::Borrowed(bytes, _) => ReleasedBuffer::Borrowed(bytes.recycle()),
            #[cfg(feature = "alloc")]
            Self::Owned {
                frame,
                original_capacity,
            } => {
                drop(frame);
                ReleasedBuffer::Owned {
                    capacity: original_capacity,
                }
            }
        }
    }
}

/// Storage released by retiring an authenticated receipt.
pub enum ReleasedBuffer<'out> {
    /// The caller's complete, erased output slice.
    Borrowed(&'out mut [u8]),
    /// The receipt no longer owns the original frame.
    #[cfg(feature = "alloc")]
    Owned {
        /// Original allocation charge, whether the storage was dropped or transferred.
        capacity: usize,
    },
}

impl fmt::Debug for ReleasedBuffer<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Borrowed(bytes) => f.debug_tuple("RecycledSlice").field(&bytes.len()).finish(),
            #[cfg(feature = "alloc")]
            Self::Owned { capacity } => f
                .debug_struct("ReleasedFrame")
                .field("capacity", capacity)
                .finish(),
        }
    }
}

pub(super) struct Scratch<'work>(pub(super) &'work mut [u8]);

impl<'work> Scratch<'work> {
    pub(super) fn new(bytes: &'work mut [u8]) -> Self {
        bytes.zeroize();
        Self(bytes)
    }

    fn recycle(mut self) -> &'work mut [u8] {
        self.0.zeroize();
        mem::take(&mut self.0)
    }
}

impl Drop for Scratch<'_> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Scratch<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scratch")
            .field("bytes", &self.0.len())
            .finish_non_exhaustive()
    }
}

/// Caller slices for opening an immutable BOX. The receipt returns only the
/// authenticated inner frame; complete slices are erased when retired.
#[derive(Debug)]
pub struct OpenBuffers<'work, 'out> {
    scratch: Option<Scratch<'work>>,
    output: Scratch<'out>,
}

impl<'work, 'out> OpenBuffers<'work, 'out> {
    /// Decrypt into scratch and copy the authenticated message into output.
    #[must_use]
    pub const fn separate(scratch: &'work mut [u8], output: &'out mut [u8]) -> Self {
        Self {
            scratch: Some(Scratch(scratch)),
            output: Scratch(output),
        }
    }

    /// Decrypt in one output slice of at least the ciphertext length, and keep
    /// the authenticated message as a subrange of that slice.
    #[must_use]
    pub const fn in_place(output: &'out mut [u8]) -> Self {
        Self {
            scratch: None,
            output: Scratch(output),
        }
    }

    /// Return the erased output slice. Any separate scratch is also erased.
    #[must_use]
    pub fn recycle(self) -> &'out mut [u8] {
        self.output.recycle()
    }

    pub(super) fn payload<'input, 'buffer>(
        &'buffer mut self,
        ciphertext: &'input [u8],
    ) -> Result<Payload<'input, 'buffer>, Error> {
        let used = ciphertext
            .len()
            .checked_sub(dv::PAYLOAD_PREFIX)
            .ok_or(Error::Truncated)?;
        let work = if let Some(scratch) = &mut self.scratch {
            if self.output.0.len() < used {
                return Err(Error::Capacity);
            }
            &mut *scratch.0
        } else {
            &mut *self.output.0
        };
        let work = work.get_mut(..ciphertext.len()).ok_or(Error::Capacity)?;
        Payload::separate(ciphertext, work)
    }

    pub(super) fn authenticated(self, used: usize) -> PlaintextBuffer<'out> {
        let offset = if let Some(scratch) = &self.scratch {
            self.output.0[..used]
                .copy_from_slice(&scratch.0[dv::PAYLOAD_PREFIX..dv::PAYLOAD_PREFIX + used]);
            0
        } else {
            dv::PAYLOAD_PREFIX
        };
        PlaintextBuffer::Borrowed(self.output, offset..offset + used)
    }
}
