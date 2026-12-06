//! Bounded storage for original GAP PUT frames and their ownership records.

use gnunet_types::Error;
use gnunet_wire::official::fs_gap::Put;
#[cfg(feature = "alloc")]
use gnunet_wire::official::{FrameBuffer, OwnedFrame};
use zeroize::Zeroize;

pub(super) enum Frame<'bytes> {
    Encoded(&'bytes [u8]),
    Datastore(Put<'bytes>),
}

impl Frame<'_> {
    fn wire_size(&self) -> Result<usize, Error> {
        match self {
            Self::Encoded(frame) => Ok(frame.len()),
            Self::Datastore(put) => put.encoded_len(),
        }
    }

    fn write(self, output: &mut [u8]) -> Result<(), Error> {
        match self {
            Self::Encoded(frame) => output.copy_from_slice(frame),
            Self::Datastore(put) => {
                put.encode(output)?;
            }
        }
        Ok(())
    }
}

enum Backing<'bytes> {
    Borrowed(&'bytes mut [u8]),
    #[cfg(feature = "alloc")]
    Owned {
        limit: usize,
        buffer: FrameBuffer,
    },
}

enum State<Record> {
    Empty,
    Staged(usize),
    Retained { length: usize, record: Record },
}

pub(super) struct Slot<'bytes, Record = ()> {
    backing: Backing<'bytes>,
    state: State<Record>,
}

impl<'bytes, Record> Slot<'bytes, Record> {
    pub(super) const fn borrowed(buffer: &'bytes mut [u8]) -> Self {
        Self {
            backing: Backing::Borrowed(buffer),
            state: State::Empty,
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn limited(limit: usize) -> Self {
        Self {
            backing: Backing::Owned {
                limit,
                buffer: FrameBuffer::default(),
            },
            state: State::Empty,
        }
    }

    pub(super) fn limit(&self) -> usize {
        match &self.backing {
            Backing::Borrowed(buffer) => buffer.len(),
            #[cfg(feature = "alloc")]
            Backing::Owned { limit, .. } => *limit,
        }
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        let State::Retained { length, .. } = self.state else {
            return &[];
        };
        match &self.backing {
            Backing::Borrowed(buffer) => &buffer[..length],
            #[cfg(feature = "alloc")]
            Backing::Owned { buffer, .. } => buffer.bytes(),
        }
    }

    pub(super) fn record(&self) -> Option<&Record> {
        match &self.state {
            State::Retained { record, .. } => Some(record),
            State::Empty | State::Staged(_) => None,
        }
    }

    pub(super) fn record_mut(&mut self) -> Option<&mut Record> {
        match &mut self.state {
            State::Retained { record, .. } => Some(record),
            State::Empty | State::Staged(_) => None,
        }
    }

    pub(super) fn retain(&mut self, frame: Frame<'_>, record: Record) -> Result<(), Error> {
        let length = self.write_frame(frame, 0)?;
        self.state = State::Retained { length, record };
        Ok(())
    }

    fn write_frame(&mut self, frame: Frame<'_>, _headroom: usize) -> Result<usize, Error> {
        if !matches!(self.state, State::Empty) {
            return Err(Error::WouldBlock);
        }
        let length = frame.wire_size()?;
        if length > self.limit() {
            return Err(Error::Capacity);
        }
        match &mut self.backing {
            Backing::Borrowed(buffer) => {
                if let Err(error) = frame.write(&mut buffer[..length]) {
                    buffer[..length].zeroize();
                    return Err(error);
                }
            }
            #[cfg(feature = "alloc")]
            Backing::Owned { limit, buffer } => {
                let headroom = if _headroom <= *limit - length {
                    _headroom
                } else {
                    0
                };
                let owned = match frame {
                    Frame::Encoded(input) => FrameBuffer::copy_from(input, headroom)?,
                    Frame::Datastore(put) => {
                        let mut owned = FrameBuffer::zeroed(length, headroom)?;
                        put.encode(owned.bytes_mut())?;
                        owned
                    }
                };
                if owned.retained_bytes() > *limit {
                    return Err(Error::Capacity);
                }
                *buffer = owned;
            }
        }
        Ok(length)
    }

    pub(super) fn clear(&mut self) {
        let length = match core::mem::replace(&mut self.state, State::Empty) {
            State::Staged(length) | State::Retained { length, .. } => length,
            State::Empty => return,
        };
        self.erase(length);
    }

    fn erase(&mut self, length: usize) {
        match &mut self.backing {
            Backing::Borrowed(buffer) => buffer[..length].zeroize(),
            #[cfg(feature = "alloc")]
            Backing::Owned { buffer, .. } => *buffer = FrameBuffer::default(),
        }
    }
}

impl Slot<'_> {
    pub(super) fn has_result(&self) -> bool {
        matches!(self.state, State::Retained { .. })
    }

    pub(super) fn is_staged(&self) -> bool {
        matches!(self.state, State::Staged(_))
    }

    pub(super) fn stage(&mut self, frame: Frame<'_>, headroom: usize) -> Result<(), Error> {
        self.state = State::Staged(self.write_frame(frame, headroom)?);
        Ok(())
    }

    pub(super) fn publish(&mut self) -> Result<(), Error> {
        let State::Staged(length) = self.state else {
            return Err(Error::Conflict);
        };
        self.state = State::Retained { length, record: () };
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub(super) fn take_owned(&mut self) -> Option<OwnedFrame> {
        if !self.has_result() {
            return None;
        }
        let Backing::Owned { buffer, .. } = &mut self.backing else {
            return None;
        };
        self.state = State::Empty;
        Some(core::mem::take(buffer).freeze())
    }
}
