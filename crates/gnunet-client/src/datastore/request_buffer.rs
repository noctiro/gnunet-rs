//! Storage for an admitted outbound DATASTORE frame.
use super::Request;
use gnunet_types::Error;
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

    pub(super) fn transfer(
        &mut self,
        reserve: impl FnOnce(usize) -> Result<(), Error>,
    ) -> Result<OwnedFrame, Error> {
        reserve(self.0.as_ref().ok_or(Error::NotReady)?.retained_bytes())?;
        self.0.take().ok_or(Error::NotReady)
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
