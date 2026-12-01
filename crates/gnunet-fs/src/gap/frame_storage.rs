//! Bounded storage for original GAP PUT frames and their ownership records.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use gnunet_types::Error;
use gnunet_wire::official::fs_gap::Put;
use zeroize::Zeroize;
#[cfg(feature = "alloc")]
use zeroize::Zeroizing;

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
        buffer: Zeroizing<Vec<u8>>,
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
                buffer: Zeroizing::new(Vec::new()),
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
            Backing::Owned { buffer, .. } => buffer,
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
        let length = self.write_frame(frame)?;
        self.state = State::Retained { length, record };
        Ok(())
    }

    fn write_frame(&mut self, frame: Frame<'_>) -> Result<usize, Error> {
        if !matches!(self.state, State::Empty) {
            return Err(Error::WouldBlock);
        }
        let length = frame.wire_size()?;
        if length > self.limit() {
            return Err(Error::Capacity);
        }
        let write = match &mut self.backing {
            Backing::Borrowed(buffer) => frame.write(&mut buffer[..length]),
            #[cfg(feature = "alloc")]
            Backing::Owned { buffer, .. } => {
                buffer
                    .try_reserve_exact(length)
                    .map_err(|_| Error::Capacity)?;
                if let Frame::Encoded(input) = frame {
                    buffer.extend_from_slice(input);
                    Ok(())
                } else {
                    buffer.resize(length, 0);
                    frame.write(buffer)
                }
            }
        };
        if let Err(error) = write {
            self.erase(length);
            return Err(error);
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
            Backing::Owned { buffer, .. } => *buffer = Zeroizing::new(Vec::new()),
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

    pub(super) fn stage(&mut self, frame: Frame<'_>) -> Result<(), Error> {
        self.state = State::Staged(self.write_frame(frame)?);
        Ok(())
    }

    pub(super) fn publish(&mut self) -> Result<(), Error> {
        let State::Staged(length) = self.state else {
            return Err(Error::Conflict);
        };
        self.state = State::Retained { length, record: () };
        Ok(())
    }
}
