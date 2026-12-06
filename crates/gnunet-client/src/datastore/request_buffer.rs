//! Storage for an admitted outbound DATASTORE frame.
use super::Request;
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use gnunet_wire::official::datastore::{DATA_LEN, DataHeader, MAX_VALUE_BYTES};
#[cfg(feature = "alloc")]
use gnunet_wire::official::{FrameBuffer, OwnedFrame};

pub trait RequestBuffer {
    fn fits(&self, length: usize) -> bool;
    fn encode(&mut self, request: Request<'_>, length: usize) -> Result<(), Error>;
    fn bytes(&self) -> &[u8];
    fn clear(&mut self);
}

pub struct Borrowed<'a> {
    bytes: &'a mut [u8],
    length: usize,
}

impl<'a> Borrowed<'a> {
    pub(super) const fn new(bytes: &'a mut [u8]) -> Self {
        Self { bytes, length: 0 }
    }
}

impl RequestBuffer for Borrowed<'_> {
    fn fits(&self, length: usize) -> bool {
        self.bytes.len() >= length
    }

    fn encode(&mut self, request: Request<'_>, _length: usize) -> Result<(), Error> {
        self.length = request.encode(self.bytes)?;
        Ok(())
    }

    fn bytes(&self) -> &[u8] {
        &self.bytes[..self.length]
    }

    fn clear(&mut self) {
        self.length = 0;
    }
}

#[cfg(feature = "alloc")]
pub struct Owned(Option<OwnedFrame>);

#[cfg(feature = "alloc")]
impl Owned {
    pub(super) const fn new() -> Self {
        Self(None)
    }

    pub(super) fn adopt(&mut self, frame: OwnedFrame) {
        self.0 = Some(frame);
    }

    pub(super) fn transfer(
        &mut self,
        reserve: impl FnOnce(usize) -> Result<(), Error>,
    ) -> Result<OwnedFrame, Error> {
        reserve(self.0.as_ref().ok_or(Error::NotReady)?.retained_bytes())?;
        self.0.take().ok_or(Error::NotReady)
    }
}

/// Exclusive storage for producing a PUT value directly in its outbound frame.
/// Encode the canonical header before submitting the resulting request.
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct PutBuffer(FrameBuffer);

#[cfg(feature = "alloc")]
impl PutBuffer {
    /// Allocate the exact wire extent, with an initially zero-filled value.
    ///
    /// # Errors
    /// A value beyond the supplied frame limit or wire limit is refused before
    /// allocation. Allocation failure is also refused.
    pub fn new(value_bytes: usize, frame_limit: usize) -> Result<Self, Error> {
        let length = DATA_LEN.checked_add(value_bytes).ok_or(Error::Overflow)?;
        if value_bytes > MAX_VALUE_BYTES || length > frame_limit {
            return Err(Error::TooLarge);
        }
        Ok(Self(FrameBuffer::zeroed(length, 0)?))
    }

    /// Complete encoded request length, including the DATASTORE header.
    #[must_use]
    pub fn encoded_len(&self) -> usize {
        self.0.len()
    }

    /// Mutable storage for the entire value; the protocol header is private.
    pub fn value_mut(&mut self) -> &mut [u8] {
        &mut self.0.bytes_mut()[DATA_LEN..]
    }

    /// Finalize the request in its original allocation for inspection or submission.
    ///
    /// # Errors
    /// Returns a protocol error if the canonical header cannot be encoded.
    pub fn prepare(mut self, header: DataHeader<'_>) -> Result<PreparedPut, Error> {
        header.encode_put(self.0.bytes_mut())?;
        Ok(PreparedPut(self.0.freeze()))
    }
}

/// An immutable canonical PUT, ready to submit from its original allocation.
/// Preparing a PUT grants no queue slot or reservation authority.
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct PreparedPut(OwnedFrame);

#[cfg(feature = "alloc")]
impl PreparedPut {
    /// Exact bytes the client will send if it admits this PUT.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.0.bytes()
    }

    pub(super) fn into_frame(self) -> OwnedFrame {
        self.0
    }
}

#[cfg(feature = "alloc")]
impl RequestBuffer for Owned {
    fn fits(&self, _length: usize) -> bool {
        true
    }

    fn encode(&mut self, request: Request<'_>, length: usize) -> Result<(), Error> {
        let mut frame = FrameBuffer::zeroed(length, 0)?;
        request.encode(frame.bytes_mut())?;
        self.0 = Some(frame.freeze());
        Ok(())
    }

    fn bytes(&self) -> &[u8] {
        self.0.as_ref().map_or(&[], OwnedFrame::bytes)
    }

    fn clear(&mut self) {
        self.0 = None;
    }
}
