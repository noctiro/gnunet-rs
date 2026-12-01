//! Byte storage for one record or small control reply.

use core::fmt;
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use gnunet_wire::official::{FrameBuffer, FrameInput, FrameStorage, FrameView, SharedFrame};

use super::{Record, Response, record_envelope};

struct BorrowedBytes<'a> {
    buffer: &'a mut [u8],
    used: usize,
}

impl<'a> BorrowedBytes<'a> {
    const fn new(buffer: &'a mut [u8]) -> Self {
        Self { buffer, used: 0 }
    }

    fn as_slice(&self) -> &[u8] {
        &self.buffer[..self.used]
    }

    fn retain<T>(
        &mut self,
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.used != 0 {
            return Err(Error::Conflict);
        }
        let target = self.buffer.get_mut(..length).ok_or(Error::Capacity)?;
        let value = write(target)?;
        self.used = length;
        Ok(value)
    }
}

/// Borrowed storage for allocation-free callers, or one immutable host frame.
pub(super) struct RecordBytes<'a> {
    storage: RecordStorage<'a>,
}

enum RecordStorage<'a> {
    Fixed(BorrowedBytes<'a>),
    #[cfg(feature = "alloc")]
    Growing {
        limit: usize,
        frame: Option<FrameStorage>,
    },
}

impl<'a> RecordBytes<'a> {
    pub(super) const fn borrowed(buffer: &'a mut [u8]) -> Self {
        Self {
            storage: RecordStorage::Fixed(BorrowedBytes::new(buffer)),
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) const fn lazy(limit: usize) -> Self {
        Self {
            storage: RecordStorage::Growing { limit, frame: None },
        }
    }

    pub(super) fn limit(&self) -> usize {
        match &self.storage {
            RecordStorage::Fixed(bytes) => bytes.buffer.len(),
            #[cfg(feature = "alloc")]
            RecordStorage::Growing { limit, .. } => *limit,
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn is_growing(&self) -> bool {
        matches!(self.storage, RecordStorage::Growing { .. })
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        match &self.storage {
            RecordStorage::Fixed(bytes) => bytes.as_slice(),
            #[cfg(feature = "alloc")]
            RecordStorage::Growing { frame, .. } => frame.as_ref().map_or(&[], FrameStorage::bytes),
        }
    }

    pub(super) fn retain(
        &mut self,
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<(), Error> {
        match &mut self.storage {
            RecordStorage::Fixed(bytes) => bytes.retain(length, write),
            #[cfg(feature = "alloc")]
            RecordStorage::Growing { limit, frame } => {
                if frame.is_some() {
                    return Err(Error::Conflict);
                }
                if length > *limit {
                    return Err(Error::Capacity);
                }
                let mut body = FrameBuffer::zeroed(length, 0)?;
                write(body.bytes_mut())?;
                *frame = Some(body.freeze().into());
                Ok(())
            }
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn retain_shared(&mut self, original: &SharedFrame) -> Result<(), Error> {
        match &mut self.storage {
            RecordStorage::Fixed(bytes) => bytes.retain(original.bytes().len(), |out| {
                out.copy_from_slice(original.bytes());
                Ok(())
            }),
            RecordStorage::Growing { limit, frame } => {
                if frame.is_some() {
                    return Err(Error::Conflict);
                }
                if original.retained_bytes() > *limit {
                    return Err(Error::Capacity);
                }
                *frame = Some(original.clone().into());
                Ok(())
            }
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn retain_input(
        &mut self,
        input: &mut FrameInput<'_>,
        limit: usize,
    ) -> Result<SharedFrame, Error> {
        match &mut self.storage {
            RecordStorage::Fixed(bytes) => bytes.retain(input.bytes().len(), |out| {
                let frame = SharedFrame::try_retain(input, limit)?;
                out.copy_from_slice(frame.bytes());
                Ok(frame)
            }),
            RecordStorage::Growing { limit: room, frame } => {
                if frame.is_some() {
                    return Err(Error::Conflict);
                }
                let original = SharedFrame::try_retain(input, limit.min(*room))?;
                *frame = Some(original.clone().into());
                Ok(original)
            }
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn matches(&self, original: &SharedFrame) -> bool {
        if let RecordStorage::Growing {
            frame: Some(FrameStorage::Shared(retained)),
            ..
        } = &self.storage
        {
            retained.ptr_eq(original)
        } else {
            self.as_slice() == original.bytes()
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn view(&mut self) -> FrameView<'_> {
        match &mut self.storage {
            RecordStorage::Fixed(bytes) => FrameView::borrowed(bytes.as_slice()),
            RecordStorage::Growing { frame, .. } => match frame {
                Some(frame) => frame.view(),
                None => FrameView::borrowed(&[]),
            },
        }
    }

    pub(super) fn clear(&mut self) {
        match &mut self.storage {
            RecordStorage::Fixed(bytes) => bytes.used = 0,
            #[cfg(feature = "alloc")]
            RecordStorage::Growing { frame, .. } => *frame = None,
        }
    }
}

impl fmt::Debug for RecordBytes<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecordBytes")
            .field("limit", &self.limit())
            .field("len", &self.as_slice().len())
            .finish()
    }
}

/// One live notification, encoded lazily for the eligible monitor rows.
pub(super) struct RecordNotice<'a> {
    response: Response<'a>,
    pub(super) length: usize,
    #[cfg(feature = "alloc")]
    shared: Option<SharedFrame>,
}

impl<'a> RecordNotice<'a> {
    pub(super) fn new(record: Record<'a>) -> Result<Self, Error> {
        let response = Response::Record(record_envelope(0, record));
        Ok(Self {
            response,
            length: response.encoded_len()?,
            #[cfg(feature = "alloc")]
            shared: None,
        })
    }

    pub(super) fn retain_in(&mut self, body: &mut RecordBytes<'_>) -> Result<(), Error> {
        #[cfg(feature = "alloc")]
        if body.is_growing() {
            let frame = match &self.shared {
                Some(frame) => frame,
                None => self.shared.insert(encode_shared_record(self.response)?),
            };
            return body.retain_shared(frame);
        }
        body.retain(self.length, |out| self.response.encode(out).map(|_| ()))
    }
}

#[cfg(feature = "alloc")]
pub(super) fn encode_shared_record(response: Response<'_>) -> Result<SharedFrame, Error> {
    let mut body = FrameBuffer::zeroed(response.encoded_len()?, 0)?;
    response.encode(body.bytes_mut())?;
    SharedFrame::try_new(body.freeze()).map_err(|rejected| rejected.reason)
}

// STORE_RESULT and ITERATE_END are the largest fixed PEERSTORE control frames.
const CONTROL_BYTES: usize = 12;

#[derive(Clone, Copy, Debug)]
pub(super) struct ControlFrame {
    bytes: [u8; CONTROL_BYTES],
    length: usize,
}

impl ControlFrame {
    pub(super) fn encode(response: Response<'_>) -> Result<Self, Error> {
        let mut bytes = [0; CONTROL_BYTES];
        let length = response.encode(&mut bytes)?;
        Ok(Self { bytes, length })
    }

    pub(super) fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.length]
    }
}
